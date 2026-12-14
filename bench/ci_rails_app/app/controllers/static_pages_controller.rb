# frozen_string_literal: true

class StaticPagesController < ApplicationController
  SITES_ROOT = Rails.root.join("storage", "sites").to_s.freeze

  def show
    site = PagesSite.find_by(slug: params[:slug])
    return head :not_found unless site && site.public_access?

    file_path = site.resolve_file(SITES_ROOT, params[:path])
    return head :not_found unless file_path

    send_file file_path, disposition: "inline"
  end
end
