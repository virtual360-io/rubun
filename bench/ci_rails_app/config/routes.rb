Rails.application.routes.draw do
  slug_format = /[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?/

  get "up" => "rails/health#show", as: :rails_health_check
  root "home#index"

  get "docs", to: "docs#show", as: :docs

  get "boards/:slug", to: "boards#show", constraints: { slug: slug_format }, as: :board
  get "boards/:slug/items/:id", to: "items#show", constraints: { slug: slug_format, id: /\d+/ }, as: :board_item

  namespace :api do
    namespace :v1 do
      get "boards/:slug", to: "boards#show", constraints: { slug: slug_format }
      get "items/:id", to: "items#show", constraints: { id: /\d+/ }
      patch "items/:id", to: "items#update", constraints: { id: /\d+/ }
    end
  end

  get "sites/:slug(/*path)", to: "static_pages#show", constraints: { slug: slug_format }, format: false, as: :static_site
end
