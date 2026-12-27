"""Routes of PHP applications in the route inventory (REQ-059)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import jsonschema
import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
from analyzers.route_inventory import build_inventory  # noqa: E402

SCHEMA = json.loads((ROOT / "schemas" / "route-inventory.schema.json").read_text(encoding="utf-8"))
SIGNED_IN = {"middleware_present", "decorator_present"}


def _inventory(root: Path, files: dict[str, str]) -> dict:
    for name, source in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source, encoding="utf-8")
    inventory = build_inventory(root)
    jsonschema.validate(inventory, SCHEMA)
    return inventory


def _shown(inventory: dict) -> set[str]:
    return {f"{r['method']} {r['path']}" for r in inventory["routes"]}


def _route(inventory: dict, shown: str) -> dict:
    found = [r for r in inventory["routes"] if f"{r['method']} {r['path']}" == shown]
    assert len(found) == 1, (shown, sorted(_shown(inventory)))
    return found[0]


def _unread(inventory: dict) -> list[str]:
    return inventory["coverage"]["unsupported_route_files"]


LARAVEL = """<?php
use App\\Http\\Controllers\\{OrderController, HomeController as Home};
use Illuminate\\Support\\Facades\\Route;
const VERSION = 'v3';
Route::get('/', fn () => 'x');
Route::get('/' . VERSION . '/x/{a?}', [Home::class, 'show']);
Route::prefix('admin')->middleware(['auth', 'can:manage'])->group(function () {
    Route::match(['get', 'post'], 'users/{user}', [Home::class, 'show'])->where('user', '[0-9]+');
    Route::controller(Home::class)->group(function () {
        Route::post('/orders', 'store')->withoutMiddleware('auth');
    });
    Route::group(['prefix' => '/deep/', 'middleware' => 'throttle:6'], function () {
        Route::any('all', 'HomeController@show');
    });
});
Route::middleware('guest')->get('sign-in', [Home::class, 'show']);
// Route::get('/commented', 'x');
/* Route::get('/block', 'x'); */
$text = "Route::get('/quoted', 'x')";
"""
HOME = """<?php
namespace App\\Http\\Controllers;
class HomeController extends Controller {
    public function show() { return 1; }

    public function store() { return 1; }
}
"""


def test_laravel_groups_give_their_prefix_and_middleware_to_the_route(tmp_path: Path) -> None:
    inventory = _inventory(tmp_path, {"routes/web.php": LARAVEL, "app/Http/Controllers/HomeController.php": HOME})
    assert _shown(inventory) == {
        "GET /",
        "GET /v3/x/{a?}",
        "GET /admin/users/{user}",
        "POST /admin/users/{user}",
        "POST /admin/orders",
        "ANY /admin/deep/all",
        "GET /sign-in",
    }
    assert _unread(inventory) == []
    user = _route(inventory, "GET /admin/users/{user}")
    assert (user["framework"], user["handler_file"], user["handler_line"]) == ("laravel", "routes/web.php", 8)
    assert (user["handler_module"], user["handler_module_line"]) == ("app/Http/Controllers/HomeController.php", 4)
    assert user["authn_signal"] in SIGNED_IN and user["authz_signal"] in SIGNED_IN
    assert _route(inventory, "ANY /admin/deep/all")["authn_signal"] in SIGNED_IN
    # Taken-back and guest middleware prove no sign-in, and no route is called unprotected for it.
    for shown in ("POST /admin/orders", "GET /sign-in", "GET /"):
        assert _route(inventory, shown)["authn_signal"] == "unknown"


def test_laravel_resources_become_single_routes_of_existing_actions(tmp_path: Path) -> None:
    routes = """<?php
use Illuminate\\Support\\Facades\\Route;
Route::resource('photos', PhotoController::class);
Route::resource('photos.comments', 'CommentController')->only(['index', 'destroy']);
Route::resource('stories.replies', 'ReplyController')->shallow()->only('show');
Route::apiResource('categories', 'CategoryController');
Route::resources(['boxes' => 'BoxController'], ['only' => ['show']]);
"""
    controller = """<?php
class PhotoController extends Controller {
    public function __construct() { $this->middleware('auth')->except(['index']); }
    public function index() {}
    public function destroy($id) {}
}
class Controller {}
"""
    inventory = _inventory(tmp_path, {"routes/web.php": routes, "app/PhotoController.php": controller})
    assert _shown(inventory) == {
        "GET /photos",
        "DELETE /photos/{photo}",
        "GET /photos/{photo}/comments",
        "DELETE /photos/{photo}/comments/{comment}",
        "GET /replies/{reply}",
        "GET /categories",
        "POST /categories",
        "GET /categories/{category}",
        "PUT /categories/{category}",
        "DELETE /categories/{category}",
        "GET /boxes/{box}",
    }
    assert _route(inventory, "DELETE /photos/{photo}")["authn_signal"] in SIGNED_IN
    assert _route(inventory, "GET /photos")["authn_signal"] == "unknown"


@pytest.mark.parametrize(
    "loader",
    [
        (
            "bootstrap/app.php",
            "<?php\nreturn Application::configure()->withRouting(web: __DIR__.'/../routes/web.php', "
            "api: __DIR__.'/../routes/api.php', apiPrefix: 'internal/v1')->create();\n",
        ),
        (
            "app/Providers/RouteServiceProvider.php",
            "<?php\nclass P { function boot() { $this->routes(function () {\n"
            "Route::middleware('auth:sanctum')->prefix('internal/v1')->group(base_path('routes/api.php'));\n}); } }\n",
        ),
        (
            "app/Providers/RouteServiceProvider.php",
            "<?php\nclass P { function map() {\n"
            "Route::group(['prefix' => 'internal/v1'], function ($router) { require base_path('routes/api.php'); });\n} }\n",
        ),
    ],
)
def test_laravel_route_file_takes_the_prefix_it_is_loaded_with(tmp_path: Path, loader: tuple[str, str]) -> None:
    api = "<?php\nuse Illuminate\\Support\\Facades\\Route;\nRoute::get('users', 'U@list');\n"
    inventory = _inventory(tmp_path, {"routes/api.php": api, loader[0]: loader[1]})
    assert _shown(inventory) == {"GET /internal/v1/users"}
    guarded = "sanctum" in loader[1]
    assert (inventory["routes"][0]["authn_signal"] in SIGNED_IN) is guarded


def test_an_unstated_path_part_is_unknown_and_the_file_a_gap(tmp_path: Path) -> None:
    source = """<?php
use Illuminate\\Support\\Facades\\Route;
Route::prefix(config('app.admin'))->group(function () { Route::post('users', 'U@store'); });
Route::match($verbs, '/x', 'U@x');
Route::get('/plain', 'U@plain');
"""
    api = "<?php\nuse Illuminate\\Support\\Facades\\Route;\nRoute::get('/items', 'I@list');\n"
    inventory = _inventory(tmp_path, {"routes/web.php": source, "routes/api.php": api})
    assert _shown(inventory) == {
        "POST /{unknown}/users",
        "UNKNOWN /x",
        "GET /plain",
        "GET /{unknown}/items",
    }
    assert _route(inventory, "POST /{unknown}/users")["confidence"] == "low"
    assert _unread(inventory) == ["routes/api.php", "routes/web.php"]


def test_routes_a_package_registers_stay_a_gap(tmp_path: Path) -> None:
    source = "<?php\nuse Illuminate\\Support\\Facades\\Route;\nAuth::routes();\nRoute::get('/a', 'A@b');\n"
    inventory = _inventory(tmp_path, {"routes/web.php": source})
    assert _shown(inventory) == {"GET /a"}
    assert _unread(inventory) == ["routes/web.php"]


SYMFONY = """<?php
namespace App\\Controller;
use Symfony\\Component\\Routing\\Attribute\\Route;
#[Route('/post')]
final class PostController extends AbstractController {
    public const PATH = '/new';

    #[Route('/', name: 'index', methods: ['GET'])]
    #[Route('/page/{page}', methods: 'GET')]
    public function index(): Response {}

    #[Route(path: self::PATH, methods: [Request::METHOD_GET, 'POST'])]
    #[IsGranted('ROLE_ADMIN')]
    public function create(): Response {}

    #[IsGranted('IS_AUTHENTICATED_FULLY')]
    #[Route('/mine')]
    public function mine(): Response {}

    /**
     * @Route("/old/{id}", name="old", methods={"DELETE"})
     */
    public function old($id) {}

    private function helper() { return $this->redirectToRoute('index'); }
}
"""


def test_symfony_attributes_and_annotations_with_class_and_configuration_prefix(tmp_path: Path) -> None:
    files = {
        "src/Controller/PostController.php": SYMFONY,
        "src/Controller/PingController.php": "<?php\nnamespace App\\Controller;\n#[Route('/ping', methods: ['GET'])]\n"
        "class PingController {\n    public function __invoke() {}\n}\n",
        "config/routes.yaml": "controllers:\n    resource: ../src/Controller/\n    type: attribute\n    prefix: /{_locale}\n"
        "legacy:\n    path: /legacy\n    controller: App\\Controller\\PostController::old\n    methods: [GET]\n"
        "when@dev:\n    tool:\n        path: /_tool\n",
    }
    inventory = _inventory(tmp_path, files)
    assert _shown(inventory) == {
        "GET /{_locale}/post/",
        "GET /{_locale}/post/page/{page}",
        "GET /{_locale}/post/new",
        "POST /{_locale}/post/new",
        "ANY /{_locale}/post/mine",
        "DELETE /{_locale}/post/old/{id}",
        "GET /{_locale}/ping",
        "GET /legacy",
    }
    create = _route(inventory, "POST /{_locale}/post/new")
    assert create["authn_signal"] in SIGNED_IN and create["authz_signal"] in SIGNED_IN
    assert (create["handler_line"], create["handler_module_line"]) == (12, 14)
    mine = _route(inventory, "ANY /{_locale}/post/mine")
    assert mine["authn_signal"] in SIGNED_IN and mine["authz_signal"] == "unknown"
    assert _route(inventory, "GET /{_locale}/post/")["authn_signal"] == "unknown"
    assert _route(inventory, "GET /legacy")["handler_module"] == "src/Controller/PostController.php"
    assert _unread(inventory) == []


def test_symfony_route_configuration_in_php_is_a_gap(tmp_path: Path) -> None:
    source = (
        "<?php\nreturn function (RoutingConfigurator $routes) { $routes->add('a', '/a')->controller(A::class); };\n"
    )
    assert _unread(_inventory(tmp_path, {"config/routes.php": source})) == ["config/routes.php"]


def test_slim_groups_middleware_and_foreign_get_calls(tmp_path: Path) -> None:
    source = """<?php
use Slim\\App;
return function (App $app) {
    $app->get('/', function ($request, $response) { return $response; });
    $app->group('/users', function (Group $group) {
        $group->get('', ListUsers::class);
        $group->map(['PUT', 'PATCH'], '/{id}', UserController::class . ':update');
    })->add(AuthenticationMiddleware::class);
    $logger = $app->get('logger');
    $answer = $client->get('/remote', $options);
};
"""
    controller = "<?php\nclass UserController {\n    public function update() {}\n}\n"
    inventory = _inventory(tmp_path, {"app/routes.php": source, "src/UserController.php": controller})
    assert _shown(inventory) == {"GET /", "GET /users", "PUT /users/{id}", "PATCH /users/{id}"}
    update = _route(inventory, "PUT /users/{id}")
    assert (update["framework"], update["handler_module"]) == ("slim", "src/UserController.php")
    assert update["authn_signal"] in SIGNED_IN
    assert _route(inventory, "GET /")["authn_signal"] == "unknown"


def test_pages_the_web_server_runs_directly(tmp_path: Path) -> None:
    files = {
        "index.php": "<?php require_once 'lib/db.php'; $page = $_GET['page']; ?>\n<h1>x</h1>\n",
        "login.php": "<?php\nif (isset($_POST['user'])) { check($_POST['user']); }\n",
        "shop/index.php": "<?php\ndefine('ROOT', '../');\nrequire ROOT . 'lib/db.php';\n"
        "$file = $level . '.php';\nrequire_once ROOT . \"shop/source/{$file}\";\n",
        "shop/source/low.php": "<?php\n$id = $_POST['id'];\n",
        "shop/source/high.php": "<?php\n$id = $_POST['id'];\n",
        "lib/db.php": "<?php\nfunction input() { return $_REQUEST['x']; }\n",
        "lib/part.php": "<?php\ndefined('APP') or die('no');\necho $_GET['x'];\n",
        "status.php": "<?php phpinfo();\n",
        "settings.php": "<?php\nreturn ['debug' => true];\n",
        "job.php": "#!/usr/bin/php\n<?php\n$x = $_GET['x'];\n",
        "tests/page.php": "<?php echo $_GET['x'];\n",
        "commented.php": "<?php\n// echo $_GET['x'];\necho 1;\n",
    }
    inventory = _inventory(tmp_path, files)
    assert _shown(inventory) == {"GET /", "POST /login.php", "POST /shop/", "GET /status.php"}
    page = _route(inventory, "POST /shop/")
    assert (page["framework"], page["handler_file"], page["authn_signal"]) == ("php", "shop/index.php", "unknown")
    assert _unread(inventory) == []


def test_only_files_below_the_document_root_are_pages(tmp_path: Path) -> None:
    files = {
        "htdocs/index.php": "<?php echo $_GET['a'];\n",
        "htdocs/admin/save.php": "<?php save($_POST['a']);\n",
        "src/Reader.php": "<?php\nclass Reader { function read() { return $_GET['a']; } }\n",
    }
    inventory = _inventory(tmp_path, files)
    assert _shown(inventory) == {"GET /", "POST /admin/save.php"}
    # No page includes the class in a way the reader can follow, so its input stays a gap.
    assert _unread(inventory) == ["src/Reader.php"]


def test_a_page_that_routes_by_itself_is_a_gap(tmp_path: Path) -> None:
    source = "<?php\n$parts = explode('/', $_SERVER['REQUEST_URI']);\nswitch ($parts[1]) { case 'user': user(); }\n"
    assert _unread(_inventory(tmp_path, {"index.php": source})) == ["index.php"]


def test_a_framework_front_controller_is_no_page(tmp_path: Path) -> None:
    files = {
        "public/index.php": "<?php\nrequire __DIR__.'/../vendor/autoload.php';\n$app = require 'x.php';\n$app->run();\n",
        "routes/web.php": "<?php\nuse Illuminate\\Support\\Facades\\Route;\nRoute::get('/a', 'A@b');\n",
    }
    assert _shown(_inventory(tmp_path, files)) == {"GET /a"}


def test_code_a_route_reaches_is_linked_to_it(tmp_path: Path) -> None:
    from model.case_candidates import route_facts

    files = {
        "index.php": "<?php\n$f = $level . '.php';\nrequire \"source/{$f}\";\necho $_GET['a'];\n",
        "source/low.php": "<?php\nsystem($_GET['a']);\n",
        "source/high.php": "<?php\nsystem(escapeshellarg($_GET['a']));\n",
    }
    inventory = _inventory(tmp_path, files)
    facts = route_facts(tmp_path, inventory, None)
    assert [row["chain"] for row in facts["routes"].values()] == [
        [["index.php", 1, 5], ["source/high.php", 1, 3], ["source/low.php", 1, 3]]
    ]


def test_the_authorization_check_leaves_php_routes_open(tmp_path: Path) -> None:
    from analyzers import authz_confirm

    routes = "<?php\nuse Illuminate\\Support\\Facades\\Route;\n"
    routes += "Route::middleware('auth')->get('/orders/{id}', function ($id) {\n    return Order::get($id);\n});\n"
    inventory = _inventory(tmp_path, {"routes/web.php": routes})
    assert inventory["routes"][0]["missing_authz_suspect"] is True
    document = authz_confirm.build_document(tmp_path, inventory)
    # Its rules do not know PHP: neither a finding nor an all-clear.
    assert (document["findings"], document["unresolved_suspects"]) == ([], ["R-001"])
