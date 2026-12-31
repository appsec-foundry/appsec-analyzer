"""GraphQL operations read from schema files and program code (REQ-061)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import jsonschema
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from analyzers.route_inventory import build_inventory  # noqa: E402
from model import case_candidates  # noqa: E402
from orchestrator import assessment_test_cases  # noqa: E402

SCHEMA = json.loads((ROOT / "schemas/route-inventory.schema.json").read_text(encoding="utf-8"))


def _inventory(root: Path, files: dict[str, str]) -> dict:
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    inventory = build_inventory(root)
    jsonschema.validate(inventory, SCHEMA)
    return inventory


def _operations(inventory: dict) -> dict[str, dict]:
    return {row["path"]: row for row in inventory["routes"] if row["framework"] == "graphql"}


def _handler(row: dict) -> tuple[str | None, int | None]:
    return row.get("handler_module"), row.get("handler_module_line")


def test_schema_in_a_template_names_the_resolver_the_endpoint_and_the_arguments(tmp_path: Path) -> None:
    inventory = _inventory(
        tmp_path,
        {
            "src/schema.js": """const { gql } = require('apollo-server-express');
const Note = require('./note');
// type Query { commentedOut: String }
const typeDefs = gql`
  "Entry points"
  type Query {
    note(
      id: ID!
      "how deep"
      depth: Int = 1
    ): Note
    notes: [Note!]!  # everything
  }
  type Mutation { addNote(input: NoteInput!, tags: [String] = ["a"]): Note }
`;
const resolvers = {
  Query: {
    note: (parent, args) => Note.findById(args.id),
    async notes(parent, args, { user }) {
      if (!user) throw new Error('sign in');
      return Note.find({ owner: user });
    },
  },
  Mutation: {
    addNote: async (parent, args) => {
      const user = await Note.owner(args.input);
      if (!user) throw new Error('unknown owner');
      return Note.create(args.input);
    },
  },
};
module.exports = { typeDefs, resolvers };
""",
            "src/server.js": """const server = new ApolloServer({ typeDefs, resolvers });
server.applyMiddleware({ app, path: '/gql' });
""",
        },
    )
    rows = _operations(inventory)
    assert set(rows) == {"Query note", "Query notes", "Mutation addNote"}
    assert rows["Query note"]["graphql"] == {"endpoint": "/gql", "arguments": ["id", "depth"]}
    assert rows["Mutation addNote"]["graphql"]["arguments"] == ["input", "tags"]
    assert (rows["Query note"]["handler_file"], rows["Query note"]["handler_line"]) == ("src/schema.js", 7)
    assert _handler(rows["Query note"]) == ("src/schema.js", 18)
    assert _handler(rows["Query notes"]) == ("src/schema.js", 19)
    assert rows["Query notes"]["authn_signal"] == "middleware_present"
    # A record that is not found is no missing sign-in.
    assert rows["Mutation addNote"]["authn_signal"] == "unknown"
    assert inventory["coverage"]["unsupported_route_files"] == []


def test_schema_file_operations_lead_to_resolvers_in_other_modules(tmp_path: Path) -> None:
    rows = _operations(
        _inventory(
            tmp_path,
            {
                "schema.graphql": "type Query {\n  user(id: ID!): User\n  me: User\n  orphan: Int\n}\n",
                "src/resolvers/index.ts": "import { user } from './user';\nimport account from './account';\n"
                "export default { Query: { user, me: requireAuth(account.me) } };\n",
                "src/resolvers/user.ts": "export async function user(_: unknown, args: Args): Promise<User> {\n"
                "  return db.find(args.id);\n}\n",
                "src/resolvers/account.ts": "const me = (_, args, context) => context.user;\nexport default { me };\n",
            },
        )
    )
    assert _handler(rows["Query user"]) == ("src/resolvers/user.ts", 1)
    assert _handler(rows["Query me"]) == ("src/resolvers/account.ts", 1)
    assert rows["Query me"]["authn_signal"] == "middleware_present"
    assert _handler(rows["Query orphan"]) == (None, None)
    assert "endpoint" not in rows["Query orphan"]["graphql"]


def test_renamed_root_types_and_a_root_value(tmp_path: Path) -> None:
    rows = _operations(
        _inventory(
            tmp_path,
            {
                "app.js": """const schema = buildSchema(`
  type RootQuery { course(id: Int!): Course }
  type Course { id: Int }
  schema { query: RootQuery }
`);
const course = (args) => courses.find(c => c.id === args.id);
const root = { course };
app.use('/api/graphql', requireAuth, graphqlHTTP({ schema, rootValue: root, graphiql: true }));
"""
            },
        )
    )
    assert set(rows) == {"Query course"}
    assert _handler(rows["Query course"]) == ("app.js", 6)
    assert rows["Query course"]["graphql"] == {"endpoint": "/api/graphql", "arguments": ["id"]}
    assert rows["Query course"]["authn_signal"] == "middleware_present"


def test_schema_objects_in_javascript(tmp_path: Path) -> None:
    inventory = _inventory(
        tmp_path,
        {
            "query.js": """const RootQuery = new GraphQLObjectType({
  name: 'RootQueryType',
  fields: () => ({
    book: {
      type: BookType,
      args: { id: { type: GraphQLID } },
      resolve(parent, args) {
        return db.query('select * from books where id = ' + args.id);
      },
    },
  }),
});
module.exports = RootQuery;
""",
            "schema.js": """const RootQuery = require('./query');
module.exports = new GraphQLSchema({ query: RootQuery, mutation: buildMutation() });
""",
        },
    )
    rows = _operations(inventory)
    assert set(rows) == {"Query book"}
    assert _handler(rows["Query book"]) == ("query.js", 7)
    assert rows["Query book"]["graphql"]["arguments"] == ["id"]
    # The mutation type comes from a call the source does not resolve.
    assert inventory["coverage"]["unsupported_route_files"] == ["schema.js"]


def test_decorated_resolvers_replace_the_schema_file_written_from_them(tmp_path: Path) -> None:
    rows = _operations(
        _inventory(
            tmp_path,
            {
                "schema.gql": "type Query {\n  recipe(id: String!): Recipe!\n}\n",
                "src/recipes.resolver.ts": """import { Args, Mutation, Query, Resolver } from '@nestjs/graphql';

@Resolver(() => Recipe)
export class RecipesResolver {
  constructor(private readonly service: Service) {}

  @Query(() => Recipe, { name: 'recipe' })
  async findOne(@Args('id') id: string): Promise<{ id: string }> {
    return this.service.find(id);
  }

  @Mutation(() => Boolean)
  @UseGuards(requireAuth)
  removeRecipe(@Args('id') id: string) {
    return this.service.remove(id);
  }
}
""",
                "src/items.controller.ts": "import { Query } from '@nestjs/common';\n@Controller('items')\n"
                "export class C {\n  @Get()\n  list(@Query('q') q: string) { return q; }\n}\n",
                "src/app.module.ts": "GraphQLModule.forRoot({ autoSchemaFile: 'schema.gql' });\n",
            },
        )
    )
    assert set(rows) == {"Query recipe", "Mutation removeRecipe"}
    assert (rows["Query recipe"]["handler_file"], rows["Query recipe"]["handler_line"]) == (
        "src/recipes.resolver.ts",
        7,
    )
    assert _handler(rows["Query recipe"]) == ("src/recipes.resolver.ts", 8)
    assert rows["Query recipe"]["authn_signal"] == "unknown"
    assert rows["Mutation removeRecipe"]["authn_signal"] == "middleware_present"
    assert rows["Mutation removeRecipe"]["graphql"] == {"endpoint": "/graphql", "arguments": ["id"]}


def test_graphene_types_across_modules(tmp_path: Path) -> None:
    inventory = _inventory(
        tmp_path,
        {
            "shop/orders/schema.py": """import graphene


class CancelOrder(graphene.Mutation):
    ok = graphene.Boolean()

    class Arguments:
        order_id = graphene.ID(required=True)

    def mutate(self, info, order_id):
        if not info.context.user.is_authenticated:
            raise Exception("sign in")
        return CancelOrder(ok=Order.objects.filter(id=order_id).delete())


class Query(graphene.ObjectType):
    order_list = graphene.List(OrderType, status=graphene.String(), description="All orders")

    def resolve_order_list(self, info, status=None):
        order = Order.objects.raw("select * from orders where status = '%s'" % status)
        if order is None:
            raise Exception("none")
        return order


class Mutation(graphene.ObjectType):
    cancel_order = CancelOrder.Field()
""",
            "shop/schema.py": """import graphene
import shop.orders.schema


class Query(shop.orders.schema.Query, graphene.ObjectType):
    version = graphene.String()


schema = graphene.Schema(query=Query, mutation=shop.orders.schema.Mutation)
""",
            "shop/urls.py": """urlpatterns = [
    path("graphql/", csrf_exempt(GraphQLView.as_view(graphiql=False, schema=schema))),
    path("orders/", orders),
]
""",
        },
    )
    rows = _operations(inventory)
    assert set(rows) == {"Query orderList", "Query version", "Mutation cancelOrder"}
    assert rows["Query orderList"]["graphql"] == {"endpoint": "/graphql", "arguments": ["status"]}
    assert _handler(rows["Query orderList"]) == ("shop/orders/schema.py", 19)
    assert rows["Query orderList"]["authn_signal"] == "unknown"
    assert rows["Mutation cancelOrder"]["graphql"]["arguments"] == ["orderId"]
    assert _handler(rows["Mutation cancelOrder"]) == ("shop/orders/schema.py", 10)
    assert rows["Mutation cancelOrder"]["authn_signal"] == "middleware_present"


def test_strawberry_and_ariadne(tmp_path: Path) -> None:
    berry = _operations(
        _inventory(
            tmp_path / "berry",
            {
                "main.py": """import strawberry
from strawberry.fastapi import GraphQLRouter

def get_books(author_name: str) -> list[Book]:
    return db.books(author_name)

@strawberry.type
class Query:
    books: list[Book] = strawberry.field(resolver=get_books)

    @strawberry.field(permission_classes=[IsAuthenticated])
    def one_book(self, info, book_id: int) -> Book:
        return db.book(book_id)

schema = strawberry.Schema(Query)
router = GraphQLRouter(schema)
app.include_router(router, prefix="/graphql")
"""
            },
        )
    )
    assert berry["Query books"]["graphql"] == {"endpoint": "/graphql", "arguments": ["authorName"]}
    assert _handler(berry["Query books"]) == ("main.py", 4)
    assert _handler(berry["Query oneBook"]) == ("main.py", 12)
    assert berry["Query oneBook"]["authn_signal"] == "middleware_present"

    ariadne = _operations(
        _inventory(
            tmp_path / "ariadne",
            {
                "app.py": '''from ariadne import QueryType, gql, graphql_sync, make_executable_schema

type_defs = gql("""
    type Query {
        hello(name: String): String
        bye: String
    }
""")
query = QueryType()

@query.field("hello")
def resolve_hello(_, info, name):
    return name

def resolve_bye(*_):
    return "bye"

query.set_field("bye", resolve_bye)
schema = make_executable_schema(type_defs, query)

@app.route("/graphql", methods=["POST"])
def server():
    return graphql_sync(schema, request.get_json())
'''
            },
        )
    )
    assert _handler(ariadne["Query hello"]) == ("app.py", 12)
    assert ariadne["Query hello"]["handler_line"] == 5
    assert _handler(ariadne["Query bye"]) == ("app.py", 15)
    assert ariadne["Query bye"]["graphql"] == {"endpoint": "/graphql", "arguments": []}


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("schema.js", "const schema = makeExecutableSchema({ typeDefs: loadTypes(), resolvers });\n"),
        ("schema.ts", "import { queryType } from 'nexus';\nexport const Query = queryType({ definition(t) {} });\n"),
        ("schema.js", "const t = gql`\n  type Query {\n    a: Int\n    ${sharedFields}\n  }\n`;\n"),
        ("schema.py", "import graphene\nschema = graphene.Schema(query=build_query())\n"),
        ("schema.py", "from graphql import GraphQLSchema\nschema = GraphQLSchema(query=q)\n"),
    ],
)
def test_a_schema_that_cannot_be_read_is_a_gap(tmp_path: Path, name: str, text: str) -> None:
    assert _inventory(tmp_path, {name: text})["coverage"]["unsupported_route_files"] == [name]


@pytest.mark.parametrize(
    "files",
    [
        # Requests a client sends, and the local state of its cache.
        {"client.js": "const Q = gql`\n  query GetUser($id: ID!) { user(id: $id) { name } }\n`;\n"},
        {
            "client.js": "import { gql } from '@apollo/client';\n"
            "const t = gql`\n  extend type Query {\n    open: Boolean\n  }\n`;\n"
        },
        {"tests/schema.test.js": "const t = gql`\n  type Query {\n    a: Int\n  }\n`;\n"},
        {"a.js": "// const t = gql`type Query { a: Int }`;\nconst page = { Query: { a: () => 1 } };\n"},
        {"a.py": '"""Example:\n\ntype Query {\n  a: Int\n}\n"""\nimport json\n'},
    ],
)
def test_code_without_a_graphql_api_adds_nothing(tmp_path: Path, files: dict[str, str]) -> None:
    inventory = _inventory(tmp_path, files)
    assert _operations(inventory) == {}
    assert inventory["coverage"]["unsupported_route_files"] == []


def test_an_endpoint_the_source_leaves_open_is_not_named(tmp_path: Path) -> None:
    schema = "const t = gql`\n  type Query {\n    a: Int\n  }\n`;\n"
    for name, mounts in {
        "two": "app.use('/one', graphqlHTTP({ schema }));\napp.use('/two', graphqlHTTP({ schema }));\n",
        "router": "const router = express.Router();\nrouter.use('/graphql', graphqlHTTP({ schema }));\n",
        "variable": "server.applyMiddleware({ app, path });\n",
    }.items():
        rows = _operations(_inventory(tmp_path / name, {"schema.js": schema, "server.js": mounts}))
        assert "endpoint" not in rows["Query a"]["graphql"], name


def test_same_operation_in_two_services_keeps_its_own_resolver(tmp_path: Path) -> None:
    schema = "type Query {\n  item(id: ID): Item\n}\n"
    resolver = "module.exports = { Query: { item: (_, a) => load(a.id) } };\n"
    rows = _inventory(
        tmp_path,
        {
            "one/schema.graphql": schema,
            "one/resolvers.js": resolver,
            "two/schema.graphql": schema,
            "two/resolvers.js": resolver,
        },
    )["routes"]
    assert {(r["handler_file"], r["handler_module"]) for r in rows} == {
        ("one/schema.graphql", "one/resolvers.js"),
        ("two/schema.graphql", "two/resolvers.js"),
    }


def test_the_model_gets_the_request_and_a_sink_leads_to_its_operation(tmp_path: Path) -> None:
    inventory = _inventory(
        tmp_path,
        {
            "app.js": """const typeDefs = gql`
  type Query { secret(reminder: String): String }
`;
const resolvers = {
  Query: {
    secret: async (_, args) => {
      return db.query("select * from s where r = '" + args.reminder + "'");
    },
  },
};
server.applyMiddleware({ app });
"""
        },
    )
    facts = case_candidates.route_facts(tmp_path, inventory, [], components={"api": ["app.js"]})
    (route_id,) = facts["routes"]
    assert facts["routes"][route_id]["chain"] == [["app.js", 6, 8]]
    assert assessment_test_cases._route(facts, route_id) == {
        "method": "GRAPHQL",
        "path": "Query secret",
        "graphql": {"endpoint": "/graphql", "arguments": ["reminder"]},
    }


def test_a_token_check_by_name_is_a_guard_but_a_call_on_request_data_is_not(tmp_path: Path) -> None:
    rows = {
        r["path"]: r["authn_signal"]
        for r in _inventory(
            tmp_path,
            {
                "app.js": "const app = express();\n"
                "app.post('/orders', guard.validateToken, orders.create);\n"
                "app.post('/reset', (req, res) => { if (validateToken(req.body.code)) reset(); });\n"
            },
        )["routes"]
    }
    assert rows["/orders"] == "middleware_present"
    assert rows["/reset"] != "middleware_present"
