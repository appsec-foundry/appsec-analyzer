"""Routes and access checks that a class, a file name or the framework declares (REQ-064)."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import jsonschema
import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
from analyzers.authz_confirm import build_document  # noqa: E402
from analyzers.handler_span import handler_end  # noqa: E402
from analyzers.route_inventory import build_inventory  # noqa: E402
from analyzers.source_handlers import SourceHandlers  # noqa: E402
from analyzers.source_route import UNKNOWN_GUARD, Guards, named_guards  # noqa: E402

SCHEMA = json.loads((ROOT / "schemas" / "route-inventory.schema.json").read_text(encoding="utf-8"))
SPRING = "package x;\nimport org.springframework.web.bind.annotation.*;\n"


def _inventory(root: Path, files: dict[str, str]) -> dict:
    for name, source in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source, encoding="utf-8")
    inventory = build_inventory(root)
    jsonschema.validate(inventory, SCHEMA)
    return inventory


def _access(inventory: dict) -> dict[str, str]:
    """`METHOD /path` → which signals are set: `sign-in`, `permission` or both."""
    out = {}
    for r in inventory["routes"]:
        key = f"{r['method']} {r['path']}"
        assert key not in out, key
        found = [n for n, s in (("sign-in", "authn_signal"), ("permission", "authz_signal")) if "present" in r[s]]
        out[key] = "+".join(found)
    return out


def _route(inventory: dict, shown: str) -> dict:
    return next(r for r in inventory["routes"] if f"{r['method']} {r['path']}" == shown)


def _code(root: Path, route: dict) -> str:
    """The lines of the route's own code."""
    ((file, first, last),) = SourceHandlers(root, []).spans(route)
    return "\n".join((root / file).read_text(encoding="utf-8").split("\n")[first - 1 : last])


# --- names of guards ---------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("JwtAuthGuard", Guards(True, False)),
        ("ApiKeyGuard", Guards(True, False)),
        ("RolesGuard", Guards(True, True)),
        ("IsAdminUser", Guards(True, True)),
        ("login_required", Guards(True, False)),
        ("ThrottlerGuard", Guards()),
        ("ValidateAntiForgeryToken", Guards()),
        ("OptionalJwtAuthGuard", Guards()),
        ("RedirectAuthenticatedUserMixin", Guards()),
    ],
)
def test_a_guard_name_counts_only_for_what_it_says(name: str, expected: Guards) -> None:
    assert named_guards([name]) == (expected, [])


def test_a_guard_with_an_unclear_name_is_kept_as_unknown() -> None:
    assert named_guards(["WorkspaceGuard"]) == (Guards(), ["WorkspaceGuard"])


# --- NestJS --------------------------------------------------------------------

NEST = {
    "src/main.ts": "async function start() {\n  const app = await NestFactory.create(AppModule)\n"
    "  app.setGlobalPrefix('api', { exclude: ['health'] })\n  app.enableVersioning({ type: VersioningType.URI })\n}\n",
    "src/orders.controller.ts": """import { Controller, Get } from '@nestjs/common'
import { PATHS } from './paths'
@Controller({ path: PATHS.orders, version: '2' })
@UseGuards(JwtAuthGuard)
export class OrdersController extends ReadController {
  constructor(private readonly orders: OrdersService) {}
  @Get(':id')
  @ApiOkResponse({ description: 'a } in a text' })
  async findOne(@Param('id') id: string): Promise<{ id: string }> {
    return this.orders.findOne(id)
  }
  @Delete([':id', ':id/all'])
  @Roles('admin')
  remove(@Param('id') id: string) { return this.orders.remove(id) }
  @Public()
  @Post()
  create() { return 1 }
}
""",
    "src/paths.ts": "export const PATHS = { orders: 'orders' }\n",
    "src/read.controller.ts": "export abstract class ReadController {\n  @Get('count') count() { return 1 }\n}\n",
    "src/health.controller.ts": "@Controller()\nexport class HealthController {\n  @Get('health') ok() {}\n}\n",
    "src/text.ts": "const sample = `@Controller('fake') class Fake { @Get('x') x() {} }`\n// @Controller('old')\n",
}


def test_nestjs_joins_prefix_version_and_class_path_and_reads_class_guards(tmp_path: Path) -> None:
    inventory = _inventory(tmp_path, NEST)
    assert _access(inventory) == {
        "GET /api/v2/orders/:id": "sign-in",
        "DELETE /api/v2/orders/:id": "sign-in+permission",
        "DELETE /api/v2/orders/:id/all": "sign-in+permission",
        "POST /api/v2/orders": "",
        "GET /api/v2/orders/count": "sign-in",
        "GET /health": "",
    }
    one = _route(inventory, "GET /api/v2/orders/:id")
    assert (one["handler_file"], one["handler_line"], one["handler_module_line"]) == ("src/orders.controller.ts", 7, 9)
    assert one["guard_lines"] == [4]
    assert _code(tmp_path, one).rstrip().endswith("this.orders.findOne(id)\n  }")
    assert "declared public" in _route(inventory, "POST /api/v2/orders")["notes"]


def test_nestjs_global_guard_covers_all_but_marked_routes_and_other_programs(tmp_path: Path) -> None:
    controller = "@Controller('{0}')\nexport class A{0} {{\n  @Get() all() {{}}\n  @Public() @Post() add() {{}}\n}}\n"
    inventory = _inventory(
        tmp_path,
        {
            "apps/shop/src/main.ts": "NestFactory.create(AppModule)\n",
            "apps/shop/src/auth/auth.module.ts": "@Module({ providers: [{ provide: APP_GUARD, useClass: JwtAuthGuard }] })\n"
            "export class AuthModule {}\n",
            "apps/shop/src/a.controller.ts": controller.format("shop"),
            "apps/jobs/src/main.ts": "NestFactory.create(JobsModule)\n",
            "apps/jobs/src/b.controller.ts": controller.format("jobs"),
        },
    )
    assert _access(inventory) == {"GET /shop": "sign-in", "POST /shop": "", "GET /jobs": "", "POST /jobs": ""}


def test_nestjs_reads_composed_decorators_and_keeps_an_unknown_guard_open(tmp_path: Path) -> None:
    inventory = _inventory(
        tmp_path,
        {
            "src/secure.ts": "export const Secured2 = () => applyDecorators(ApiBearerAuth(), UseGuards(AuthGuard('jwt')))\n",
            "src/a.controller.ts": "@Controller('a')\nexport class A {\n  @Secured2()\n  @Get(':id') one() {}\n"
            "  @UseGuards(AuthGuard('jwt'), WorkspaceGuard)\n  @Get('w/:id')\n"
            "  async two(@Param('id') id) { return repo.findOne(id) }\n  @Get(process.env.X) three() {}\n}\n",
        },
    )
    access = _access(inventory)
    assert access == {"GET /a/:id": "sign-in", "GET /a/w/:id": "sign-in", "GET /a/{unknown}": ""}
    assert UNKNOWN_GUARD + "WorkspaceGuard" in _route(inventory, "GET /a/w/:id")["notes"]
    # The unknown guard may check who owns the object, so no finding claims that nobody does.
    assert build_document(tmp_path, inventory)["findings"] == []
    # The path from the environment is a gap that the report names.
    assert inventory["coverage"]["unsupported_route_files"] == ["src/a.controller.ts"]


# --- Next.js -------------------------------------------------------------------


def test_nextjs_takes_paths_from_files_and_reads_session_checks(tmp_path: Path) -> None:
    inventory = _inventory(
        tmp_path,
        {
            "package.json": '{"dependencies": {"next": "15"}}',
            "next.config.js": "module.exports = { basePath: '/shop' }\n",
            "src/app/(main)/api/orders/[id]/route.ts": """import { auth } from '@/auth'
export async function GET(req: Request, { params }: { params: { id: string } }) {
  const session = await auth()
  if (!session?.user) return new Response(null, { status: 401 })
  return Response.json(await db.order.findUnique({ where: { id: params.id } }))
}
export const DELETE = withRole('admin', async (req) => { return new Response() })
const save = async () => new Response()
export { save as PUT }
export const dynamic = 'force-dynamic'
""",
            "src/app/api/_private/route.ts": "export function GET() {}\n",
            "src/pages/api/users/[...slug].ts": "import type { NextApiRequest } from 'next'\n"
            "export default async function handler(req, res) {\n  if (req.method !== 'POST') return res.status(405).end()\n"
            "  const session = await getServerSession(req, res)\n  console.log(session)\n}\n",
        },
    )
    assert _access(inventory) == {
        "GET /shop/api/orders/{id}": "sign-in",
        "PUT /shop/api/orders/{id}": "",
        "DELETE /shop/api/orders/{id}": "sign-in+permission",
        # The session is read, but a missing one does not end the function.
        "POST /shop/api/users/{slug}": "",
    }
    assert "findUnique" in _code(tmp_path, _route(inventory, "GET /shop/api/orders/{id}"))
    assert _route(inventory, "PUT /shop/api/orders/{id}")["handler_module_line"] == 8


def test_nextjs_server_actions_are_entry_points_and_their_component_is_not(tmp_path: Path) -> None:
    inventory = _inventory(
        tmp_path,
        {
            "next.config.mjs": "export default {}\n",
            "app/actions.ts": "// shared\n'use server'\nexport async function removeOrder(orderId: string) {\n"
            "  await requireUser()\n  await db.order.delete({ where: { id: orderId } })\n}\n",
            "app/page.tsx": "export default function Page() {\n  async function save(data: FormData) {\n    'use server'\n"
            "    await db.save(data)\n  }\n  return <form action={async () => {\n    'use server'\n    await signOut()\n  }}/>\n}\n",
        },
    )
    assert _access(inventory) == {
        "POST Server Action removeOrder": "sign-in",
        "POST Server Action save": "",
        "POST Server Action (inline)": "",
    }
    assert "object-id argument" in _route(inventory, "POST Server Action removeOrder")["notes"]


@pytest.mark.parametrize(
    ("middleware", "expected", "note"),
    [
        (
            "export { auth as middleware } from './auth'\nauth()\nexport const config = { matcher: ['/api/:path*'] }",
            True,
            False,
        ),
        ("export default withAuth({})\nexport const config = { matcher: '/((?!api|_next).*)' }", False, False),
        ("export default withAuth({})\nexport const config = { matcher: ['/(a|b)+x'] }", False, True),
        ("export default auth((req) => { if (req.nextUrl.pathname == '/x') return })", False, True),
        ("export function middleware() { log('auth') }", False, False),
    ],
)
def test_nextjs_middleware_counts_only_where_its_matcher_is_read(tmp_path, middleware, expected, note) -> None:
    inventory = _inventory(
        tmp_path,
        {"next.config.js": "", "middleware.ts": middleware + "\n", "app/api/a/route.ts": "export function GET() {}\n"},
    )
    route = _route(inventory, "GET /api/a")
    assert (route["authn_signal"] == "middleware_present") is expected
    assert any("may check the sign-in" in n for n in route["notes"]) is note


def test_files_named_like_nextjs_in_another_framework_are_no_routes(tmp_path: Path) -> None:
    inventory = _inventory(tmp_path, {"src/pages/api/data.ts": "export default function data() {}\n"})
    assert inventory["routes"] == []


# --- Fastify -------------------------------------------------------------------


def test_fastify_joins_plugin_prefixes_and_reads_hooks_and_the_full_form(tmp_path: Path) -> None:
    inventory = _inventory(
        tmp_path,
        {
            "server.js": """const fastify = require('fastify')()
fastify.register(require('./routes/items'), { prefix: '/v1/items' }).register(admin, { prefix: PREFIX })
const PREFIX = '/admin'
async function admin (f, opts) {
  f.addHook('onRequest', async (req) => { await req.jwtVerify() })
  f.get('/stats', async () => 1)
  f.route({ method: ['GET', 'POST'], url: '/x/:id', preHandler: f.verifyAdmin, async handler (req) { return 1 } })
}
fastify.get('/open', async () => 1)
""",
            "routes/items.js": "module.exports = async function (app, opts) {\n  app.get('/', async () => [])\n"
            "  app.delete('/:id', { onRequest: [app.authenticate] }, async (req) => 1)\n}\n",
        },
    )
    assert _access(inventory) == {
        "GET /v1/items": "",
        "DELETE /v1/items/:id": "sign-in",
        "GET /admin/stats": "sign-in",
        "GET /admin/x/:id": "sign-in+permission",
        "POST /admin/x/:id": "sign-in+permission",
        "GET /open": "",
    }
    assert {r["framework"] for r in inventory["routes"]} == {"fastify"}


def test_fastify_autoload_uses_folders_as_prefix(tmp_path: Path) -> None:
    inventory = _inventory(
        tmp_path,
        {
            "app.ts": "import AutoLoad from '@fastify/autoload'\nexport default async (fastify, opts) => {\n"
            "  fastify.register(AutoLoad, { dir: join(__dirname, 'routes'), options: { prefix: '/api' } })\n}\n",
            "routes/users/index.ts": "import { FastifyInstance } from 'fastify'\n"
            "export default async function (fastify: FastifyInstance) {\n  fastify.get<{ Params: P }>('/:id', async () => 1)\n}\n",
        },
    )
    assert list(_access(inventory)) == ["GET /api/users/:id"]


# --- Spring --------------------------------------------------------------------

KOTLIN_SECURITY = """package x
import org.springframework.security.config.annotation.web.invoke
@Configuration
@EnableMethodSecurity
class SecurityConfig {
  @Bean
  @Order(1)
  fun api(http: HttpSecurity): SecurityFilterChain {
    http {
      securityMatcher("/api/**")
      authorizeHttpRequests {
        authorize(HttpMethod.DELETE, "/api/orders/*", hasRole("ADMIN"))
        authorize(anyRequest, authenticated)
      }
      httpBasic { }
    }
    return http.build()
  }
  @Bean
  fun rest(http: HttpSecurity): SecurityFilterChain {
    http.authorizeHttpRequests { it.requestMatchers("/open/**").permitAll().anyRequest().authenticated() }
    return http.build()
  }
}
"""


def test_spring_in_kotlin_reads_mappings_and_both_security_styles(tmp_path: Path) -> None:
    inventory = _inventory(
        tmp_path,
        {
            "Security.kt": KOTLIN_SECURITY,
            "Orders.kt": """package x
import org.springframework.web.bind.annotation.*
const val BASE = "/api/orders"
@RestController
@RequestMapping(BASE)
class Orders(private val repo: Repo) {
  @GetMapping("/{id}")
  suspend fun one(@PathVariable id: Long): Order = repo
    .findById(id)
    .orElseThrow()
  @DeleteMapping("/{id}") fun remove(@PathVariable id: Long) = repo.deleteById(id)
  @RequestMapping(value = ["/a", "/b"], method = [RequestMethod.POST])
  @PreAuthorize("hasRole('ADMIN')")
  fun add(@RequestBody o: Order): Order { return repo.save(o) }
  @GetMapping("/${'$'}{x}") fun dynamic() = 1
}
@RestController class Open { @GetMapping("/open/x") fun x(): String { return "{" } }
""".replace("${'$'}", "$"),
        },
    )
    assert _access(inventory) == {
        "GET /api/orders/{id}": "sign-in",
        "DELETE /api/orders/{id}": "sign-in+permission",
        "POST /api/orders/a": "sign-in+permission",
        "POST /api/orders/b": "sign-in+permission",
        "GET /<unresolved>": "",
        "GET /open/x": "",
    }
    one = _route(inventory, "GET /api/orders/{id}")
    assert one["authentication_methods"] == ["basic"]
    assert _code(tmp_path, one).endswith(".orElseThrow()")
    assert _route(inventory, "GET /open/x")["authn_signal"] == "absent"


JAVA_SECURITY = (
    SPRING
    + """@Configuration
@EnableMethodSecurity
class Sec {
  @Bean SecurityFilterChain chain(HttpSecurity http) throws Exception {
    http.authorizeHttpRequests(a -> a.requestMatchers("/open/**").permitAll().anyRequest().authenticated());
    return http.build();
  }
}
"""
)


def test_spring_reads_mappings_of_an_implemented_interface(tmp_path: Path) -> None:
    inventory = _inventory(
        tmp_path,
        {
            "Sec.java": JAVA_SECURITY,
            "OrderApi.java": SPRING
            + '@RequestMapping("/v2")\npublic interface OrderApi extends BaseApi<Order, Long> {\n'
            + '  @GetMapping("/orders/{id}")\n  Order one(@PathVariable Long id);\n'
            + '  @DeleteMapping("/orders/{id}")\n  @PreAuthorize("hasRole(\'ADMIN\')")\n  void remove(Long id);\n'
            + '  @GetMapping("/unused") void unused();\n}\n',
            "BaseApi.java": SPRING + 'interface BaseApi<T, K> {\n  @PostMapping("/copy") void copy();\n}\n',
            "OrderController.java": SPRING
            + "@RestController\npublic class OrderController implements OrderApi {\n"
            + "  @Override\n  public Order one(Long id) { return repo.findById(id).orElseThrow(); }\n"
            + "  @Override public void remove(Long id) { repo.deleteById(id); }\n  public void copy() { }\n"
            + '  @PostMapping("/own") public void own() { }\n}\n',
            "Generated.java": SPRING
            + "@RestController\nclass Generated implements UsersApi {\n  public void a() { }\n}\n",
        },
    )
    assert _access(inventory) == {
        "GET /v2/orders/{id}": "sign-in",
        "DELETE /v2/orders/{id}": "sign-in+permission",
        "POST /v2/copy": "sign-in",
        "POST /v2/own": "sign-in",
    }
    one = _route(inventory, "GET /v2/orders/{id}")
    assert (one["handler_file"], one["handler_module"]) == ("OrderApi.java", "OrderController.java")
    assert "findById" in _code(tmp_path, one)
    # The interface of this controller is generated at build time.
    assert inventory["coverage"]["unsupported_route_files"] == ["Generated.java"]


def test_spring_functional_routes_take_the_path_of_their_blocks(tmp_path: Path) -> None:
    inventory = _inventory(
        tmp_path,
        {
            "Sec.java": JAVA_SECURITY,
            "Routes.java": SPRING
            + """class Routes {
  @Bean RouterFunction<ServerResponse> r(PersonHandler ph) {
    return route().path("/person", b1 -> b1
        .nest(accept(APPLICATION_JSON), b2 -> b2.GET("/{id}", ph::one).GET(ph::list))
        .POST("/", ph::create)).build();
  }
  @Bean RouterFunction<ServerResponse> n(PersonHandler ph) {
    return nest(path("/open"), route(GET("/{id}").and(accept(J)), ph::one)).andRoute(DELETE("/x"), r -> ok());
  }
}
class PersonHandler {
  Mono<ServerResponse> one(ServerRequest r) { return repo.findById(r.pathVariable("id")); }
}
""",
            "Kt.kt": "import org.springframework.web.reactive.function.server.*\nfun routes(h: PersonHandler) = coRouter {\n"
            '  "/kt".nest {\n    GET("/{id}", h::one)\n    accept(J).nest { POST("/a") { ok().build() } }\n  }\n}\n',
        },
    )
    assert _access(inventory) == {
        "GET /person/{id}": "sign-in",
        "GET /person": "sign-in",
        "POST /person": "sign-in",
        "GET /open/{id}": "",
        "DELETE /x": "sign-in",
        "GET /kt/{id}": "sign-in",
        "POST /kt/a": "sign-in",
    }
    assert "pathVariable" in _code(tmp_path, _route(inventory, "GET /kt/{id}"))


def test_spring_data_rest_exposes_repositories_only_when_the_application_uses_it(tmp_path: Path) -> None:
    files = {
        "Orders.java": SPRING + "public interface Orders extends JpaRepository<Category, Long> {\n"
        "  @Override @RestResource(exported = false) void deleteById(Long id);\n}\n",
        "Hidden.java": SPRING + "@RepositoryRestResource(exported = false)\n"
        "public interface Hidden extends CrudRepository<Secret, Long> {}\n",
    }
    assert _inventory(tmp_path / "without", files)["routes"] == []
    files["pom.xml"] = "<artifactId>spring-boot-starter-data-rest</artifactId>"
    files["src/main/resources/application.yml"] = "spring:\n  data:\n    rest:\n      base-path: /data\n"
    inventory = _inventory(tmp_path / "with", files)
    assert sorted(_access(inventory)) == [
        "GET /data/categories",
        "GET /data/categories/{id}",
        "PATCH /data/categories/{id}",
        "POST /data/categories",
        "PUT /data/categories/{id}",
    ]
    assert {r["confidence"] for r in inventory["routes"]} == {"low"}


def test_spring_custom_access_expression_stays_open(tmp_path: Path) -> None:
    source = SPRING + (
        '@RestController\nclass A {\n  @GetMapping("/a/{id}")\n  @PreAuthorize("@access.canRead(#id)")\n'
        "  Order a(@PathVariable Long id) { return repo.findById(id).get(); }\n}\n"
    )
    inventory = _inventory(tmp_path, {"Sec.java": JAVA_SECURITY, "A.java": source})
    assert UNKNOWN_GUARD + "PreAuthorize" in _route(inventory, "GET /a/{id}")["notes"]
    assert build_document(tmp_path, inventory)["findings"] == []


# --- ASP.NET Core ----------------------------------------------------------------

PROGRAM = 'var builder = WebApplication.CreateBuilder(args);\nvar app = builder.Build();\napp.UsePathBase("/base");\n'


def test_aspnet_controllers_with_attribute_and_conventional_routes(tmp_path: Path) -> None:
    inventory = _inventory(
        tmp_path,
        {
            "Program.cs": PROGRAM
            + 'app.MapControllerRoute(name: "default", pattern: "{controller=Home}/{action=Index}/{id?}");\n',
            "Controllers/OrdersController.cs": """[ApiController, Route("api/[controller]")]
[Authorize]
public class OrdersController : ControllerBase {
  // [HttpGet("comment")]
  [HttpGet("{id:int}")]
  public async Task<ActionResult<Dictionary<string, int>>> Get(int id) => Ok(await _db.Orders.FindAsync(id));
  [HttpDelete("{id}"), Authorize(Roles = "Admin")]
  public IActionResult Delete(int id) { return NoContent(); }
  [AllowAnonymous]
  [HttpPost("~/open/[action]")]
  public IActionResult Create([FromBody] Order o) { return Ok("}"); }
  [NonAction] public void Helper() { }
  private void Other() { }
}
""",
            "Controllers/HomeController.cs": """public class HomeController : CrudController<User> {
  public IActionResult Index() { return View(); }
  [HttpPost, ValidateAntiForgeryToken] public IActionResult Edit(int id, User u) { return View(); }
}
[Authorize("Staff")]
public abstract class CrudController<T> : Controller {
  [HttpGet] public virtual async Task<IActionResult> ListAsync() { return View(); }
}
public class NotAController { public void Index() { } }
""",
        },
    )
    assert _access(inventory) == {
        "GET /base/api/Orders/{id}": "sign-in",
        "DELETE /base/api/Orders/{id}": "sign-in+permission",
        "POST /base/open/Create": "",
        "ANY /base/Home/Index": "sign-in+permission",
        "POST /base/Home/Edit/{id}": "sign-in+permission",
        "GET /base/Home/List": "sign-in+permission",
    }
    assert "FindAsync" in _code(tmp_path, _route(inventory, "GET /base/api/Orders/{id}"))


def test_aspnet_actions_of_one_name_are_routes_of_their_own_unless_a_derived_class_replaces_them(
    tmp_path: Path,
) -> None:
    inventory = _inventory(
        tmp_path,
        {
            "Program.cs": PROGRAM + "app.MapDefaultControllerRoute();\n",
            "Controllers/NotesController.cs": """public partial class NotesController : BaseController {
  [HttpGet] public IActionResult Create() => View();
  [HttpPost] public IActionResult Create(string text) { _db.Add(text); return View(); }
  [HttpGet] public override IActionResult Show() => View();
}
public abstract class BaseController : Controller {
  [HttpPost] public virtual IActionResult Show() => View();
  [HttpGet] public IActionResult Filter() => View();
  [HttpPost] public IActionResult Filter(string text) => View();
}
""",
            "Controllers/NotesController.Part.cs": """public partial class NotesController {
  [HttpPut] public IActionResult Create(int number) => View();
}
""",
        },
    )
    assert set(_access(inventory)) == {
        "GET /base/Notes/Create",
        "POST /base/Notes/Create",
        "PUT /base/Notes/Create",
        "GET /base/Notes/Show",
        "GET /base/Notes/Filter",
        "POST /base/Notes/Filter",
    }
    assert "_db.Add" in _code(tmp_path, _route(inventory, "POST /base/Notes/Create"))


def test_aspnet_groups_pass_path_and_rules_to_extension_methods(tmp_path: Path) -> None:
    inventory = _inventory(
        tmp_path,
        {
            "Program.cs": PROGRAM.replace('app.UsePathBase("/base");\n', "")
            + 'var shop = app.MapGroup("/shop").RequireAuthorization();\nshop.MapGroup("/todos").MapTodos();\n'
            'app.MapGet("/", () => "ok");\napp.MapHub<Chat>("/chat").RequireAuthorization("staff");\n'
            "cache.MapGet(key, x);\n",
            "Todos.cs": """public static class Todos {
  public static RouteGroupBuilder MapTodos(this RouteGroupBuilder group) {
    group.MapGet("/{id:int}", GetOne);
    group.MapPost("/", (Todo t) => { return 1; }).AllowAnonymous();
    return group;
  }
  static async Task<IResult> GetOne(int id, Db db) { return Results.Ok(await db.Todos.FindAsync(id)); }
}
""",
        },
    )
    assert _access(inventory) == {
        "GET /shop/todos/{id}": "sign-in",
        "POST /shop/todos": "",
        "GET /": "",
        "ANY /chat": "sign-in+permission",
    }
    assert "FindAsync" in _code(tmp_path, _route(inventory, "GET /shop/todos/{id}"))
    assert "return 1" in _code(tmp_path, _route(inventory, "POST /shop/todos"))


def test_aspnet_fallback_policy_and_razor_pages(tmp_path: Path) -> None:
    inventory = _inventory(
        tmp_path,
        {
            "Program.cs": PROGRAM.replace('app.UsePathBase("/base");\n', "")
            + "builder.Services.AddAuthorization(o => o.FallbackPolicy = o.DefaultPolicy);\n",
            "Pages/Orders/Index.cshtml.cs": "public class IndexModel : PageModel {\n  public void OnGet(int id) { }\n"
            "  public async Task<IActionResult> OnPostDeleteAsync(int id) { return Page(); }\n}\n",
            "Pages/Orders/Index.cshtml": '@page "{id:int}"\n<h1>Orders</h1>\n',
            "Pages/Login.cshtml.cs": "[AllowAnonymous]\npublic class LoginModel : PageModel {\n  public void OnGet() { }\n}\n",
        },
    )
    assert _access(inventory) == {
        "GET /Orders/{id}": "sign-in",
        "POST /Orders/{id}?handler=Delete": "sign-in",
        "GET /Login": "",
    }


# --- Django and Django REST Framework ----------------------------------------------

DRF_VIEWS = """from rest_framework import generics, viewsets
from rest_framework.permissions import AllowAny, IsAdminUser, IsAuthenticated, IsAuthenticatedOrReadOnly
class OrderViewSet(viewsets.ModelViewSet):
    permission_classes = [IsAuthenticated]
    lookup_field = "slug"
    http_method_names = ["get", "post", "delete"]
    @action(detail=True, methods=["post"], permission_classes=[IsAdminUser], url_path="close-now")
    def close(self, request, slug=None):
        return Response()
    def destroy(self, request, slug=None):
        self.get_object().delete()
class InvoiceDetail(generics.RetrieveUpdateAPIView):
    permission_classes = [IsAuthenticatedOrReadOnly]
class Export(BaseExport):
    pass
class BaseExport(APIView):
    def get(self, request, pk):
        return Response(Order.objects.get(pk=pk).data)
@api_view(["DELETE"])
@permission_classes([IsAdminUser | IsAuthenticated])
def purge(request, pk):
    pass
class Hello(APIView):
    permission_classes = [AllowAny]
    def post(self, request):
        pass
"""


def test_drf_routers_view_sets_generics_and_permissions(tmp_path: Path) -> None:
    inventory = _inventory(
        tmp_path,
        {
            "site/urls.py": "from django.urls import include, path, re_path\nfrom shop.routers import router\n"
            "urlpatterns = [path('api/', include(router.urls)), path('shop/', include('shop.urls'))]\n",
            "site/settings.py": "REST_FRAMEWORK = {'DEFAULT_PERMISSION_CLASSES': ['rest_framework.permissions.IsAuthenticated']}\n",
            "shop/routers.py": "from rest_framework.routers import DefaultRouter\nfrom . import views\n"
            "router = DefaultRouter()\nrouter.register(r'orders', views.OrderViewSet)\n",
            "shop/urls.py": "from django.urls import path, re_path\nfrom .views import Export, Hello, InvoiceDetail, purge\n"
            "urlpatterns = [\n    path('invoices/<int:pk>/', InvoiceDetail.as_view()),\n"
            "    re_path(r'^export/(?P<pk>[^/.]+)/$', Export.as_view()),\n    path('purge/<int:pk>/', purge),\n]\n"
            "urlpatterns += [path('hello/', Hello.as_view())]\n",
            "shop/views.py": DRF_VIEWS,
        },
    )
    assert _access(inventory) == {
        "GET /api/orders/": "sign-in",
        "POST /api/orders/": "sign-in",
        "GET /api/orders/<slug>/": "sign-in",
        "DELETE /api/orders/<slug>/": "sign-in",
        "POST /api/orders/<slug>/close-now/": "sign-in+permission",
        "GET /shop/invoices/<int:pk>/": "",
        "PUT /shop/invoices/<int:pk>/": "sign-in",
        "PATCH /shop/invoices/<int:pk>/": "sign-in",
        "GET /shop/export/<pk>/": "sign-in",
        "DELETE /shop/purge/<int:pk>/": "sign-in",
        "POST /shop/hello/": "",
    }
    delete = _route(inventory, "DELETE /api/orders/<slug>/")
    assert (delete["handler_file"], delete["handler_module"]) == ("shop/routers.py", "shop/views.py")
    assert "get_object" in _code(tmp_path, delete)


def test_django_views_wrappers_mixins_and_included_packages(tmp_path: Path) -> None:
    inventory = _inventory(
        tmp_path,
        {
            "urls.py": """from django.contrib.admin.views.decorators import staff_member_required
from django.urls import include, path
from views import Edit, export, login_view, report
urlpatterns = [
    path("edit/<int:pk>", Edit.as_view()),
    path("report", staff_member_required(report)),
    path("export", export),
]
urlpatterns = decorate_urlpatterns(urlpatterns, login_required)
urlpatterns += [path("login", login_view), path("other/", include("package.urls"))]
if DEBUG:
    urlpatterns += [path(PREFIX, report)]
""",
            "views.py": """from django.contrib.auth.mixins import LoginRequiredMixin
class Edit(LoginRequiredMixin, UpdateView):
    pass
def report(request):
    pass
@require_POST
@permission_required("x")
def export(request):
    pass
def login_view(request):
    pass
""",
        },
    )
    assert _access(inventory) == {
        "GET /edit/<int:pk>": "sign-in",
        "POST /edit/<int:pk>": "sign-in",
        "ANY /report": "sign-in+permission",
        "POST /export": "sign-in+permission",
        "ANY /login": "",
        "ANY /other/": "",
        "ANY /{unknown}": "",
    }
    assert inventory["coverage"]["unsupported_route_files"] == ["urls.py"]


def test_nested_drf_routers_that_reuse_a_name_end(tmp_path: Path) -> None:
    source = """from rest_framework_nested.routers import NestedSimpleRouter
from rest_framework.routers import SimpleRouter
router = SimpleRouter()
router.register("a", A)
inner = NestedSimpleRouter(router, "a", lookup="a")
inner.register("b", B)
loop = NestedSimpleRouter(loop, "c")
loop.register("d", D)
urlpatterns = [*router.urls, *inner.urls, *loop.urls]
class A(ViewSet):
    def list(self, request): pass
class B(ViewSet):
    def list(self, request): pass
class D(ViewSet):
    def list(self, request): pass
"""
    assert set(_access(_inventory(tmp_path, {"urls.py": source}))) == {
        "GET /a/",
        "GET /a/<a_pk>/b/",
        "GET /{unknown}/c/<parent_pk>/d/",
    }


# --- handler lines and hostile text ------------------------------------------------


@pytest.mark.parametrize(
    ("name", "text", "line", "last"),
    [
        ("a.kt", "fun a() = b\n  .c()\n\nfun d() {}\n", 1, 2),
        ("a.kt", '@Get("/{id}") fun a(): String {\n  return "}"\n}\n', 1, 3),
        ("a.cs", "public int A(int x)\n  => x\n  + 1;\nint b;\n", 1, 3),
        ("A.java", "Order a();\nvoid b() { }\n", 1, None),
        ("a.ts", "async a(x: { b: 1 }): Promise<{ c: 1 }> {\n  return 1\n}\nb() {}\n", 1, 3),
        ("a.py", "def a():\n    pass\n", 1, 2),
        ("a.py", "def a(:\n", 1, None),
        ("a.go", "func a() {}\n", 1, None),
        ("a.ts", "x\n", 9, None),
    ],
)
def test_the_end_of_a_handler(name: str, text: str, line: int, last: int | None) -> None:
    assert handler_end(name, text, line) == last


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("a.controller.ts", "@Controller('x') export " + "export " * 8000),
        ("a.controller.ts", "@Controller('x') class A extends " + "a." * 30000),
        ("app/a/route.ts", "export async function GET() {" + "\n" * 60000),
        ("X.cs", "class AController : Controller { public " + "async " * 10000),
        ("X.java", SPRING + "RouterFunction " + "GET(" * 15000),
        ("X.java", SPRING + "RouterFunction " + 'path("a", ' * 6000),
        ("f.js", "const f = fastify();\n" + "f.register(a).register(b)\n" * 2000),
        ("urls.py", "urlpatterns = [" + "path('a', x)," * 4000 + "]"),
    ],
)
def test_hostile_text_is_read_in_bounded_time(tmp_path: Path, name: str, text: str) -> None:
    started = time.monotonic()
    _inventory(tmp_path, {name: text})
    assert time.monotonic() - started < 10
