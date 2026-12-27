"""Routes of Ruby applications in the route inventory (REQ-059)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import jsonschema

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
from analyzers.route_inventory import build_inventory  # noqa: E402
from analyzers.source_handlers import SourceHandlers  # noqa: E402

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


# The expected paths of the first three tests are what Rails 7.2 itself lists for these routes,
# without `PUT` beside `PATCH`.
def test_rails_resources_nest_with_member_collection_concern_and_shallow(tmp_path: Path) -> None:
    source = """Rails.application.routes.draw do
  concern :likes do
    post :like, on: :member
  end
  resources :photos, only: :index, concerns: [:likes]
  resources :books, only: %i[show], shallow: true do
    resources :categories, only: [:index, :show] do
      get :preview, on: :member
      collection { get 'search' }
    end
  end
  resource :profile, only: [:show, :update] do
    get :avatar
    resources :keys, param: :fingerprint, except: %i[new edit create]
  end
end
"""
    inventory = _inventory(tmp_path, {"config/routes.rb": source})
    assert _shown(inventory) == {
        "GET /photos",
        "POST /photos/:id/like",
        "GET /books/:id",
        "GET /books/:book_id/categories",
        "GET /categories/:id",
        "GET /categories/:id/preview",
        "GET /books/:book_id/categories/search",
        "GET /profile",
        "PATCH /profile",
        "GET /profile/avatar",
        "GET /profile/keys",
        "GET /profile/keys/:fingerprint",
        "PATCH /profile/keys/:fingerprint",
        "DELETE /profile/keys/:fingerprint",
    }
    assert _unread(inventory) == []


def test_rails_scopes_and_namespaces(tmp_path: Path) -> None:
    source = """Rails.application.routes.draw do
  root to: 'home#index'
  namespace :admin do
    root to: 'home#index'
    resources :users, path: 'people', only: [] do
      member do
        post :ban, :unban
      end
      namespace(:ops) { get :log }
    end
    scope '/reports', module: :reports do
      match 'run', to: 'runs#create', via: %i[post put]
    end
  end
  scope ':locale', constraints: { locale: /de|en/ } do
    get '/about', to: 'pages#about', as: :about_page  # get '/commented'
  end
  %w[terms imprint].each do |page|
    get page, to: "static##{page}"
  end
  match '/any(.:format)', to: 'a#b', via: :all
end
"""
    inventory = _inventory(tmp_path, {"config/routes.rb": source})
    assert _shown(inventory) == {
        "GET /",
        "GET /admin",
        "POST /admin/people/:id/ban",
        "POST /admin/people/:id/unban",
        "GET /admin/people/:user_id/ops/log",
        "POST /admin/reports/run",
        "PUT /admin/reports/run",
        "GET /:locale/about",
        "GET /terms",
        "GET /imprint",
        "ANY /any",
    }


CONTROLLERS = {
    "app/controllers/application_controller.rb": """class ApplicationController < ActionController::Base
  before_action :authenticate_user
  before_action :logged_in_or_guest

  private

  def authenticate_user
    redirect_to login_path unless current_user
  end

  def logged_in_or_guest
    @user = current_user
  end

  def require_admin
    head :forbidden unless current_user.admin?
  end
end
""",
    "app/controllers/orders_controller.rb": """class OrdersController < ApplicationController
  skip_before_action :authenticate_user, only: [:index]
  before_action :require_admin, only: :destroy

  def index; end

  def destroy
    Order.find(params[:id]).destroy
  end
end
""",
    "app/views/orders/show.html.erb": "<p>x</p>\n",
}


def test_rails_actions_exist_and_their_callbacks_are_signals(tmp_path: Path) -> None:
    source = "Rails.application.routes.draw do\n  resources :orders\n  get 'o/export', to: 'orders#export'\nend\n"
    inventory = _inventory(tmp_path, {"config/routes.rb": source, **CONTROLLERS})
    # The controller serves no other resource action; an explicitly declared route stays.
    assert _shown(inventory) == {"GET /orders", "GET /orders/:id", "DELETE /orders/:id", "GET /o/export"}
    listed, removed = _route(inventory, "GET /orders"), _route(inventory, "DELETE /orders/:id")
    assert listed["authn_signal"] == "unknown"
    assert removed["authn_signal"] in SIGNED_IN and removed["authz_signal"] in SIGNED_IN
    assert _route(inventory, "GET /orders/:id")["authz_signal"] == "unknown"
    assert (removed["handler_file"], removed["handler_line"]) == ("config/routes.rb", 2)
    assert (removed["handler_module"], removed["handler_module_line"]) == ("app/controllers/orders_controller.rb", 7)
    assert SourceHandlers(tmp_path, []).spans(removed) == [("app/controllers/orders_controller.rb", 7, 9)]


def test_a_callback_that_only_loads_the_user_or_is_conditional_proves_nothing(tmp_path: Path) -> None:
    controller = """class ItemsController < ActionController::Base
  before_action :authenticate_user
  before_action :require_login, if: :private?

  def index; end

  def authenticate_user
    @user = User.find_by(id: session[:id])
  end

  def require_login
    redirect_to '/login'
  end
end
"""
    source = "Rails.application.routes.draw do\n  resources :items\nend\n"
    inventory = _inventory(tmp_path, {"config/routes.rb": source, "app/controllers/items_controller.rb": controller})
    assert _shown(inventory) == {"GET /items"}
    assert inventory["routes"][0]["authn_signal"] == "unknown"


def test_rails_routes_of_other_files_engines_and_libraries(tmp_path: Path) -> None:
    files = {
        "config/routes.rb": "Rails.application.routes.draw do\n  devise_for :users\n  scope('x') { draw(:admin) }\n"
        "  mount Shop::Engine, at: '/shop'\n  mount Sidekiq::Web => '/jobs'\n  get ENV['P'], to: 'a#b'\nend\n",
        "config/routes/admin.rb": "get 'stats', to: 'stats#show'\n",
        "engines/shop/config/routes.rb": "Shop::Engine.routes.draw do\n  get 'cart', to: 'cart#show'\nend\n",
        "engines/blog/config/routes.rb": "Blog::Engine.routes.draw do\n  get 'feed', to: 'feed#show'\nend\n",
    }
    inventory = _inventory(tmp_path, files)
    assert _shown(inventory) == {"GET /x/stats", "GET /shop/cart", "ANY /jobs", "GET /{unknown}", "GET /{unknown}/feed"}
    assert _unread(inventory) == ["config/routes.rb", "engines/blog/config/routes.rb"]


def test_sinatra_routes_with_namespace_and_rack_mount(tmp_path: Path) -> None:
    files = {
        "app.rb": """require 'sinatra/base'
class Api < Sinatra::Base
  before { cache_control :no_store }
  get '/hello/:name' do
    "Hi #{params[:name]}"
  end
  namespace '/v1' do
    post('/items') { halt 201 }
  end
  get %r{/raw/(.*)} do
  end
  def get_it = get('/x')
end
""",
        "config.ru": "require './app'\nmap('/api') { run Api }\n",
        "spec/app_spec.rb": "get '/users'\n",
    }
    inventory = _inventory(tmp_path, files)
    assert _shown(inventory) == {"GET /api/hello/:name", "POST /api/v1/items", "GET /api/{unknown}"}
    assert {r["framework"] for r in inventory["routes"]} == {"sinatra"}
    assert _unread(inventory) == ["app.rb"]


def test_verbs_of_another_router_stay_a_gap(tmp_path: Path) -> None:
    source = "class Api < Grape::API\n  get '/hello' do\n    1\n  end\nend\n"
    inventory = _inventory(tmp_path, {"api.rb": source, "Gemfile": "gem 'grape'\ngem 'sinatra'\n"})
    assert inventory["routes"] == []
    assert _unread(inventory) == ["api.rb"]
