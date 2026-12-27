# frozen_string_literal: true

require "digest"
require "fileutils"
require "json"
require "net/http"
require "open3"
require "rbconfig"
require "tmpdir"
require "uri"

module Rubun
  class Toolchain
    class Error < StandardError; end

    def initialize(root_dir:, config: Rubun.configuration)
      @root_dir = File.expand_path(root_dir.to_s)
      @config = config
    end

    def dest_dir
      File.expand_path(@config.toolchain_dir, @root_dir)
    end

    def installed_binary
      File.join(dest_dir, "bin", "rubun-rs")
    end

    # Resolves an existing rubun-rs binary across explicit config, local toolchain,
    # checkout rust/target/release, and PATH.
    def resolve_binary
      candidates = []
      candidates << @config.rubun_bin if @config.rubun_bin && !@config.rubun_bin.empty?
      candidates << installed_binary

      # Local git/path checkout of virtual360-io/rubun
      gem_repo_root = File.expand_path("../../..", __dir__)
      candidates << File.join(gem_repo_root, "rust", "target", "release", "rubun-rs")

      candidates.each do |path|
        return path if File.executable?(path) && File.file?(path)
      end

      find_on_path("rubun-rs")
    end

    # Installs the pinned prebuilt Linux/amd64 toolchain from GitHub Releases
    # (verifying SHA-256) or builds locally from the bundled rust/ workspace when on macOS/other OS.
    def install!(force: false)
      if !force && File.executable?(installed_binary) && installed_ruby_version_matches?
        return installed_binary
      end

      if prebuilt_linux_amd64?
        install_prebuilt_linux!
      else
        install_from_local_source!
      end
    end

    private

    def installed_ruby_version_matches?
      ver_file = File.join(dest_dir, "VERSION")
      return true unless File.file?(ver_file)

      line = File.read(ver_file).lines.find { |l| l.start_with?("ruby=") }
      return true unless line

      line.split("=", 2).last.to_s.strip == RUBY_VERSION
    end

    def prebuilt_linux_amd64?
      host_os = RbConfig::CONFIG["host_os"].to_s.downcase
      host_cpu = RbConfig::CONFIG["host_cpu"].to_s.downcase
      host_os.include?("linux") && %w[x86_64 amd64].include?(host_cpu)
    end

    def resolve_github_token
      token_file = ENV["RUBUN_TOKEN_FILE"]
      if token_file && File.readable?(token_file)
        t = File.read(token_file).strip
        return t unless t.empty?
      end

      %w[RUBUN_RELEASE_TOKEN GITHUB_TOKEN].each do |key|
        v = ENV[key].to_s.strip
        return v unless v.empty?
      end

      nil
    end

    def install_prebuilt_linux!
      token = resolve_github_token
      api_headers = {
        "Accept" => "application/vnd.github+json",
        "X-GitHub-Api-Version" => "2022-11-28",
        "User-Agent" => "rubun-gem/#{Rubun::VERSION}"
      }
      api_headers["Authorization"] = "Bearer #{token}" if token && !token.empty?

      release_uri = URI("https://api.github.com/repos/#{@config.toolchain_repo}/releases/tags/#{@config.toolchain_tag}")
      release_body = http_get(
        release_uri,
        headers: api_headers,
        forward_auth_on_redirect: false
      )
      release = JSON.parse(release_body)
      assets = release["assets"] || []
      asset = assets.find { |a| a["name"] == @config.toolchain_asset }
      download_url = asset && (token && !token.empty? ? asset["url"] : (asset["browser_download_url"] || asset["url"]))
      unless download_url
        raise Error, "Asset #{@config.toolchain_asset} not found in #{@config.toolchain_repo}@#{@config.toolchain_tag}"
      end

      Dir.mktmpdir("rubun_toolchain_") do |tmp|
        archive = File.join(tmp, @config.toolchain_asset)
        dl_headers = {
          "Accept" => "application/octet-stream",
          "X-GitHub-Api-Version" => "2022-11-28",
          "User-Agent" => "rubun-gem/#{Rubun::VERSION}"
        }
        dl_headers["Authorization"] = "Bearer #{token}" if token && !token.empty?
        data = http_get(
          URI(download_url),
          headers: dl_headers,
          forward_auth_on_redirect: false
        )
        File.binwrite(archive, data)

        expected = @config.toolchain_sha256.to_s.strip.downcase
        unless expected.empty?
          actual = Digest::SHA256.file(archive).hexdigest.downcase
          if actual != expected
            raise Error, "SHA-256 mismatch for #{@config.toolchain_asset}: expected #{expected}, got #{actual}"
          end
        end

        FileUtils.rm_rf(dest_dir)
        FileUtils.mkdir_p(dest_dir)
        ok = system("tar", "-xzf", archive, "-C", dest_dir)
        raise Error, "Failed to extract #{archive} into #{dest_dir}" unless ok

        FileUtils.chmod(0o755, installed_binary)
      end

      installed_binary
    end

    def install_from_local_source!
      gem_repo_root = File.expand_path("../../..", __dir__)
      rust_dir = File.join(gem_repo_root, "rust")
      if File.file?(File.join(rust_dir, "Cargo.toml")) && find_on_path("cargo")
        built = File.join(rust_dir, "target", "release", "rubun-rs")
        unless File.executable?(built)
          ok = system("cargo", "build", "--release", chdir: rust_dir)
          raise Error, "cargo build --release failed in #{rust_dir}" unless ok
        end

        FileUtils.mkdir_p(File.join(dest_dir, "bin"))
        FileUtils.mkdir_p(File.join(dest_dir, "lib"))
        FileUtils.cp(built, installed_binary)
        FileUtils.chmod(0o755, installed_binary)
        rlib = File.join(rust_dir, "target", "release", "librubun_rt.rlib")
        FileUtils.cp(rlib, File.join(dest_dir, "lib", "librubun_rt.rlib")) if File.file?(rlib)
        return installed_binary
      end

      existing = resolve_binary
      return existing if existing

      raise Error,
            "Prebuilt rubun releases currently target Linux/amd64; on #{RbConfig::CONFIG['host_os']}/#{RbConfig::CONFIG['host_cpu']}, " \
            "build `rubun-rs` from virtual360-io/rubun (`cd rust && cargo build --release`) and set RUBUN_BIN or put `rubun-rs` on PATH."
    end

    def http_get(uri, headers:, forward_auth_on_redirect:, limit: 5)
      raise Error, "Too many HTTP redirects fetching #{uri}" if limit <= 0

      Net::HTTP.start(uri.host, uri.port, use_ssl: uri.scheme == "https", open_timeout: 20, read_timeout: 120) do |http|
        req = Net::HTTP::Get.new(uri)
        headers.each { |k, v| req[k] = v }
        resp = http.request(req)
        case resp
        when Net::HTTPSuccess
          resp.body
        when Net::HTTPRedirection
          loc = URI(resp["location"])
          next_headers = headers.dup
          next_headers.delete("Authorization") unless forward_auth_on_redirect
          http_get(loc, headers: next_headers, forward_auth_on_redirect: forward_auth_on_redirect, limit: limit - 1)
        else
          raise Error, "HTTP #{resp.code} fetching #{uri}: #{resp.body.to_s[0, 300]}"
        end
      end
    end

    def find_on_path(cmd)
      ENV.fetch("PATH", "").split(File::PATH_SEPARATOR).each do |dir|
        full = File.join(dir, cmd)
        return full if File.executable?(full) && File.file?(full)
      end
      nil
    end
  end
end
