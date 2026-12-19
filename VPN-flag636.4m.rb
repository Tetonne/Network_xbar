#!/usr/bin/env ruby
# frozen_string_literal: true

# <xbar.title>VPN Checker Pro</xbar.title>
# <xbar.version>v6.3.6</xbar.version>
# <xbar.author>Tetonne & AI</xbar.author>
# <xbar.desc>Professional VPN & Network Security Analyzer — v6.3.6</xbar.desc>
# <xbar.dependencies>ruby</xbar.dependencies>
#

require 'net/http'
require 'uri'
require 'json'
require 'open3'
require 'digest'
require 'timeout'
require 'resolv'
require 'socket'
require 'fileutils'
require 'time'
require 'ipaddr'
require 'shellwords'
require 'set'
require 'logger'
require 'strscan'
require 'tmpdir'

module VPNChecker
  APP_VERSION  = '6.3.6'
  ENABLE_CACHE = true

  DEBUG_MODE       = ARGV.include?('--debug') || %w[1 true yes].include?(ENV.fetch('VPN_CHECKER_DEBUG', '').downcase) unless defined?(DEBUG_MODE)
  SHOW_FINGERPRINT = ARGV.include?('--show-fingerprint') unless defined?(SHOW_FINGERPRINT)
  RUN_TESTS        = ARGV.include?('--run-tests') unless defined?(RUN_TESTS)

  # Nom de fichier attendu : 3 chiffres de version sans points (5.9.9 > 599).
  def self.expected_file_name
    "VPN-flag#{APP_VERSION.delete('.')}.4m.rb"
  end

  # Actions xbar : le fichier réellement exécuté si son dossier ne contient pas
  # d'espace ; sinon alias ~/.xbar-plugins -> ~/Library/Application Support/xbar/
  # plugins (terminal=true perd les guillemets sur l'espace). Méthode pure.
  def self.action_script_path(script_file = $PROGRAM_NAME)
    real = File.expand_path(script_file)
    return real unless File.dirname(real).include?(' ')
    "#{Dir.home}/.xbar-plugins/#{File.basename(real)}"
  end

  # Commandes de contrôle, avec le nom de fichier donné (réel ou attendu).
  def self.control_commands(file_name = expected_file_name)
    escaped = Shellwords.escape(file_name.to_s)
    [
      "ruby -c #{escaped}",
      "ruby #{escaped} --run-tests",
      "ruby #{escaped} --debug > /tmp/out.txt 2>/tmp/err.txt; echo \"exit=$?\"; tail -n 200 /tmp/out.txt",
      "ruby #{escaped} --show-fingerprint"
    ]
  end

  module Config
    VERSION   = APP_VERSION
    CACHE_DIR = File.expand_path('~/.cache/vpn_checker').freeze
    LOG_DIR   = File.expand_path('~/.logs/vpn_checker').freeze
    STATE_FILE = File.join(CACHE_DIR, 'state.json').freeze
    TOR_EXIT_CACHE_FILE = File.join(CACHE_DIR, 'tor_exit_addresses.json').freeze
    TOR_EXIT_CACHE_TTL = 6 * 60 * 60
    PERFORMANCE_CACHE_FILE = File.join(CACHE_DIR, 'performance.json').freeze
    PERFORMANCE_CACHE_TTL = 20

    MAX_TOTAL_TIMEOUT = 10.0
    HTTP_OPEN_TIMEOUT = 0.8
    HTTP_READ_TIMEOUT = 2.0

    TIMEOUT_FAST = 1.0
    TIMEOUT_SLOW = 1.5
    TIMEOUT_DNS  = 0.5
    THREADS_DEADLINE = 2.5
    TIMEOUT_TCP  = 0.5

    MAX_RETRIES               = 2
    RETRY_BACKOFF_STEPS       = [0.050, 0.100].freeze
    CIRCUIT_BREAKER_THRESHOLD = 3
    CIRCUIT_BREAKER_TIMEOUT   = 30

    IPV4_PATTERN = Regexp.new('(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)').freeze
    IPV6_PATTERN = Regexp.new(
      '(?:' \
      '(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}' \
      '|(?:::[0-9a-fA-F]{1,4}:){0,6}[0-9a-fA-F]{1,4}' \
      '|(?:[0-9a-fA-F]{1,4})?::(?:[0-9a-fA-F]{1,4}:){0,5}[0-9a-fA-F]{1,4}' \
      '|(?:[0-9a-fA-F]{1,4}:){1,2}:?(?:[0-9a-fA-F]{1,4}:){0,4}[0-9a-fA-F]{1,4}' \
      '|(?:[0-9a-fA-F]{1,4}:){1,3}:?(?:[0-9a-fA-F]{1,4}:){0,3}[0-9a-fA-F]{1,4}' \
      '|(?:[0-9a-fA-F]{1,4}:){1,4}:?(?:[0-9a-fA-F]{1,4}:){0,2}[0-9a-fA-F]{1,4}' \
      '|(?:[0-9a-fA-F]{1,4}:){1,5}:?(?:[0-9a-fA-F]{1,4}:){0,1}[0-9a-fA-F]{1,4}' \
      '|(?:[0-9a-fA-F]{1,4}:){1,6}:?(?:[0-9a-fA-F]{1,4})?' \
      '|::(?:ffff:)?(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)' \
      '|::' \
      ')'
    ).freeze
    MASK_PATTERN = IPV4_PATTERN

    DEFAULT_ALLOWED_COUNTRIES = %w[NL CH PL RO US].freeze
    DEFAULT_DENY_COUNTRIES    = %w[FR RU CN IR KP].freeze

    def self.load_country_lists
      config_file = File.expand_path('~/.config/vpn_checker/countries.json')
      return [DEFAULT_ALLOWED_COUNTRIES, DEFAULT_DENY_COUNTRIES] unless File.file?(config_file)

      begin
        json = JSON.parse(File.read(config_file))
        raise ArgumentError, 'la racine JSON doit être un objet' unless json.is_a?(Hash)

        normalize = lambda do |key, defaults|
          value = json[key]
          # Clé absente/invalide -> liste par défaut, jamais de désactivation silencieuse.
          unless value.is_a?(Array) && value.all? { |item| item.is_a?(String) && item.match?(/\A[a-z]{2}\z/i) }
            next defaults
          end
          value.map(&:upcase).uniq.freeze
        end

        [normalize.call('allowed', DEFAULT_ALLOWED_COUNTRIES),
         normalize.call('deny', DEFAULT_DENY_COUNTRIES)]
      rescue StandardError => e
        # Config est évalué avant VPNChecker::Logger : ne pas appeler Logger ici.
        Kernel.warn("[VPNChecker] countries.json ignoré (#{e.class}) ; valeurs par défaut utilisées")
        [DEFAULT_ALLOWED_COUNTRIES, DEFAULT_DENY_COUNTRIES]
      end
    end

    ALLOWED_COUNTRIES, DENY_COUNTRIES = load_country_lists

    # Remplacement anticipé de 9.9.9.9 par FDN (80.67.169.12) pour éviter les blocages en France
    PING_HOSTS = %w[1.1.1.1 8.8.8.8 80.67.169.12].freeze

    VPN_BRAND_TOKENS = %w[protonvpn mullvad nordvpn surfshark expressvpn ivpn tailscale tunnelblick viscosity zerotier].freeze
    VPN_GENERIC_PROCESS_KEYWORDS = %w[openvpn wireguard wg-quick openconnect vpnc softether strongswan racoon charon].freeze


    VPN_INTERFACE_PREFIXES = (%w[utun tun tap wg ppp ipsec vtun] + VPN_BRAND_TOKENS).freeze
    VPN_PROCESS_KEYWORDS = (VPN_GENERIC_PROCESS_KEYWORDS + VPN_BRAND_TOKENS).freeze

    PUBLIC_IP_APIS = [
      { url: 'https://api.ipify.org', priority: 1 },
      { url: 'https://checkip.amazonaws.com', priority: 2 },
      { url: 'https://icanhazip.com', priority: 3 },
      { url: 'https://ifconfig.me/ip', priority: 4 },
      { url: 'https://ipinfo.io/ip', priority: 5 }
    ].freeze

    PUBLIC_IPV6_APIS = [
      { url: 'https://api64.ipify.org', priority: 1 },
      { url: 'https://api6.ipify.org', priority: 2 }
    ].freeze
  end

  module Enums
    PTRStatus = {
      MATCH: :match, MISMATCH: :mismatch, UNKNOWN: :unknown,
      ERROR: :error, VALID: :valid, SUSPECT: :suspect
    }.freeze

    InfrastructureType = {
      RESIDENTIAL: :residential, DATACENTER: :datacenter,
      VPN_NODE: :vpn_node, UNKNOWN: :unknown, HOSTING: :hosting
    }.freeze

    ProtectionState = {
      PROTECTED: :protected, EXPOSED: :exposed, DEGRADED: :degraded
    }.freeze
  end

  URL_PATTERN = %r{https?://[^\s]+}.freeze

  # Liste blanche nettoyée des domaines et IP de confiance pour les exceptions / Split Tunnel
  TRUSTED_WHITELIST = %w[cic.fr ants.gouv.fr impots.gouv.fr lassuranceretraite.fr info-retraite.fr service-public.fr ameli.fr agirc-arrco.fr franceconnect.gouv.fr credit-agricole.fr club-services.fr noreade.fr thefork.fr ecoledirecte.com hautsdefrance.fr cfecgc.org fr.igraal.com fr.hotels.com cfe-cgc.ilucca.net login.live.com].freeze

  TRUSTED_IPS = %w[
    192.168.0.1
  ].freeze

  def self.whitelisted_domain?(host)
    return false unless host
    clean_host = host.to_s.downcase.strip
    TRUSTED_WHITELIST.any? { |domain| clean_host == domain || clean_host.end_with?(".#{domain}") }
  end

  # Comparaison par IPAddr, pas par chaîne.
  def self.whitelisted_ip?(ip)
    return false unless ip
    begin
      addr = IPAddr.new(ip.to_s.strip)
    rescue IPAddr::InvalidAddressError, ArgumentError
      return false
    end
    TRUSTED_IPS.any? do |trusted|
      begin
        addr == IPAddr.new(trusted)
      rescue IPAddr::InvalidAddressError, ArgumentError
        false
      end
    end
  end

  VPN_PROVIDERS = {
    /proton/i                    => "ProtonVPN",
    /mullvad/i                   => "Mullvad",
    /nordvpn/i                   => "NordVPN",
    /surfshark/i                 => "Surfshark",
    /expressvpn/i                => "ExpressVPN",
    /ivpn/i                      => "IVPN",
    /cyberghost/i                => "CyberGhost",
    /private\.internet\.access/i => "Private Internet Access",
    /hidemyass/i                 => "HideMyAss",
    /purevpn/i                   => "PureVPN",
    /astrill/i                   => "Astrill",
    /vyprvpn/i                   => "VyprVPN",
    /windscribe/i                => "Windscribe",
    /m247/i                      => "M247",
    /digitalocean/i              => "DigitalOcean",
    /ovh/i                       => "OVH",
    /worldstream/i               => "WorldStream",
    /tailscale/i                 => "Tailscale",
    /cloudflare/i                => "Cloudflare",
    /google/i                    => "Google Cloud",
    /amazon|aws/i                => "AWS",
    /microsoft|azure/i           => "Azure",
    /oracle/i                    => "Oracle Cloud",
    /linode/i                    => "Linode",
    /hetzner/i                   => "Hetzner",
    /leaseweb/i                  => "Leaseweb",
    /contabo/i                   => "Contabo",
    /vultr/i                     => "Vultr"
  }.freeze

  RESIDENTIAL_ASNS = {
    3215  => 'Orange',
    12322 => 'Free',
    5430  => 'SFR',
    15557 => 'Bouygues',
    21502 => 'SFR'
  }.freeze


  TRUSTED_DNS = %w[1.1.1.1 1.0.0.1 2606:4700:4700::1111 2606:4700:4700::1001 8.8.8.8 8.8.4.4 2001:4860:4860::8888 2001:4860:4860::8844 9.9.9.9 149.112.112.112 2620:fe::fe 2620:fe::9 94.140.14.14 94.140.15.15 2a10:50c0::ad1:ff 2a10:50c0::ad2:ff 80.67.169.12 80.67.169.40 2001:910:800::12 2001:910:800::40].freeze


  DNS_PROVIDERS = {
    # Résolveurs publics (v4 + équivalents v6 : mêmes libellés)
    "1.1.1.1"           => "☁️ Cloudflare",
    "1.0.0.1"           => "☁️ Cloudflare",
    "2606:4700:4700::1111" => "☁️ Cloudflare",
    "2606:4700:4700::1001" => "☁️ Cloudflare",
    "8.8.8.8"           => "🟦 Google",
    "8.8.4.4"           => "🟦 Google",
    "2001:4860:4860::8888" => "🟦 Google",
    "2001:4860:4860::8844" => "🟦 Google",
    "80.67.169.12"      => "🌐 FDN",
    "9.9.9.9"           => "🌐 Quad9 [À SURVEILLER FR]",
    "149.112.112.112"   => "🌐 Quad9 [À SURVEILLER FR]",
    "2620:fe::fe"       => "🌐 Quad9 [À SURVEILLER FR]",
    "94.140.14.14"      => "🛡 AdGuard",
    "94.140.15.15"      => "🛡 AdGuard",
    "49.12.223.2"       => "🔐 DNSforge",
    "49.12.43.208"      => "🔐 DNSforge",
    # Relais locaux / privés (indices non exhaustifs, jamais une preuve)
    "127.0.0.1"         => "🔐 DNSCrypt / Proxy Local",
    "::1"               => "🔐 DNSCrypt / Proxy Local",
    "10.2.0.1"          => "🔐 ProtonVPN",
    "10.96.0.1"         => "🔐 ProtonVPN",
    "10.124.0.1"        => "🔐 ProtonVPN",
    "10.7.0.1"          => "🔐 NordVPN",
    "10.8.0.1"          => "🔐 Subnet OpenVPN par défaut (fournisseur non prouvé)",
    "10.64.0.1"         => "🔐 Mullvad",
    "100.100.100.100"   => "🔐 Tailscale (MagicDNS)"
  }.freeze




  def self.valid_ip?(ip)
    return false if ip.nil?

    ip_str = ip.to_s.strip
    return false if ip_str.empty? || ip_str.include?('/')

    # IPAddr accepte CIDR/masque : rejeter tout sauf une adresse seule.
    addr = IPAddr.new(ip_str)
    return false if addr.to_s != ip_str && addr.to_string != ip_str.downcase
    # IPv6 non canonique admis (régression 5.50), CIDR refusé.

    true
  rescue StandardError
    false
  end

  module Helpers
    module_function

    def evaluate_ptr_status(ptr, org, vpn_active: false)
      return { status: Enums::PTRStatus[:UNKNOWN], valid: false } if ptr.nil? || ptr.to_s.empty? || ptr.to_s.include?("Inconnu")

      ptr_down = ptr.to_s.downcase
      org_down = org.to_s.downcase

      has_known_pattern = vpn_related_keywords?(ptr_down) || ptr_down.include?('hosted-by')

      org_tokens = org_down.scan(/[a-z0-9]+/).reject { |t| %w[inc ltd corp gmbh bv llc sa].include?(t) || t.length <= 2 }
      matches_org = org_tokens.any? { |token| ptr_down.include?(token) }

      if matches_org || has_known_pattern
        { status: Enums::PTRStatus[:VALID], valid: true }
      elsif vpn_active
        { status: Enums::PTRStatus[:SUSPECT], valid: false }
      else
        { status: Enums::PTRStatus[:UNKNOWN], valid: false }
      end
    end

    def reverse_dns_status(ptr, org, ip, vpn_active: false)
      res = evaluate_ptr_status(ptr, org, vpn_active: vpn_active)
      case res[:status]
      when Enums::PTRStatus[:VALID]
        { status: res[:status], label: "✅ PTR Cohérent (#{ptr})", alert: false }
      when Enums::PTRStatus[:SUSPECT]
        { status: res[:status], label: "🚨 PTR Suspect (#{ptr})", alert: true }
      else
        { status: Enums::PTRStatus[:UNKNOWN], label: nil, alert: false }
      end
    end

    def clean_str(val, fallback = 'Inconnu')
      return fallback if val.nil?
      sanitized = val.to_s
                 .gsub(/[\u00A0\u2000-\u200B\u202F\uFEFF]/, ' ')
                 .gsub(/[\u202A-\u202E\u2066-\u2069]/, '') # Suppression des marques Bidi
                 .gsub(/\p{Cc}|\p{Cf}/, '')                 # Suppression des caractères de contrôle et de format
                 .strip
      sanitized.empty? ? fallback : sanitized
    end

    # Matching centralisé des fournisseurs VPN ; retourne le nom ou nil.
    def detect_vpn_provider(text)
      return nil if text.nil? || text.empty?
      text_down = text.to_s.downcase
      VPNChecker::VPN_PROVIDERS.each do |pattern, name|
        return name if pattern.match?(text_down)
      end
      nil
    end

    # Check if text contains VPN-related keywords (for PTR evaluation)
    def vpn_related_keywords?(text)
      return false if text.nil? || text.empty?
      text_down = text.to_s.downcase
      VPNChecker::Config::VPN_BRAND_TOKENS.any? { |token| text_down.include?(token) } ||
        text_down.include?('vpn') ||
        text_down.include?('datacenter') ||
        text_down.include?('hosting') ||
        text_down.include?('nodes') ||
        text_down.include?('servers') ||
        text_down.include?('cloud')
    end

    def sanitize_log_message(msg)
      msg.to_s
         .gsub(Config::MASK_PATTERN, '[IP_MASKED]')
         .gsub(URL_PATTERN, '[URL_REDACTED]')
         .gsub(/"(latitude|longitude|lat|lon|city|region|location)":\s*("[^"]+"|[0-9.-]+)/i, '"\1": "[REDACTED]"')
         .gsub(/(bearer|token|key|auth|secret)=([a-z0-9_-]+)/i, '\1=[REDACTED]')
    end
  end

  class Logger
    class << self
      def instance
        @instance ||= begin
          FileUtils.mkdir_p(VPNChecker::Config::LOG_DIR, mode: 0700) rescue nil
          log_file = File.join(VPNChecker::Config::LOG_DIR, 'vpn_checker.log')
          logger = ::Logger.new(log_file, 7, 1_048_576)
          logger.level = ::Logger::INFO
          logger
        end
      end

      def info(msg)
        safe = VPNChecker::Helpers.sanitize_log_message(msg)
        instance.info(safe) rescue nil
        $stderr.puts "[INFO] #{safe}" if DEBUG_MODE
      end

      def warn(msg)
        safe = VPNChecker::Helpers.sanitize_log_message(msg)
        instance.warn(safe) rescue nil
        $stderr.puts "[WARN] #{safe}" if DEBUG_MODE
      end

      def error(msg, context: {})
        safe = VPNChecker::Helpers.sanitize_log_message("#{msg} #{context.empty? ? '' : context}")
        instance.error(safe) rescue nil
        $stderr.puts "[ERROR] #{safe}" if DEBUG_MODE
      end

      def debug(msg)
        return unless DEBUG_MODE
        safe = VPNChecker::Helpers.sanitize_log_message(msg)
        instance.debug(safe) rescue nil
      end

      def log_timeout(context_name, details = '')
        warn("[TIMEOUT] Dépassement de délai dans #{context_name} #{details}".strip)
      end
    end
  end

  module Core
    Logger = VPNChecker::Logger
  end

  class ServiceCircuitBreaker
    def initialize(threshold = Config::CIRCUIT_BREAKER_THRESHOLD, timeout = Config::CIRCUIT_BREAKER_TIMEOUT)
      @threshold = threshold
      @timeout   = timeout
      @failures  = {}
      @open_until = {}
      @mutex     = Mutex.new
    end

    def allow?(host)
      @mutex.synchronize do
        now = monotonic_now
        if @open_until[host] && @open_until[host] > now
          return false
        elsif @open_until[host] && @open_until[host] <= now
          @open_until.delete(host)
          @failures[host] = 0
        end
        true
      end
    end

    def record_failure(host)
      @mutex.synchronize do
        @failures[host] = (@failures[host] || 0) + 1
        if @failures[host] >= @threshold
          @open_until[host] = monotonic_now + @timeout
          Logger.warn("Circuit Breaker DÉCLENCHÉ pour #{host} (Ouvert pendant #{@timeout}s)")
        end
      end
    end

    def record_success(host)
      @mutex.synchronize do
        @failures[host] = 0
        @open_until.delete(host)
      end
    end

    private

    # Une horloge monotone ne recule pas lorsque l'heure système est corrigée.
    def monotonic_now
      Process.clock_gettime(Process::CLOCK_MONOTONIC)
    end
  end

  class FlagTracer
    def self.save_current_state(state_hash)
      return unless VPNChecker::ENABLE_CACHE
    
      dir = Config::CACHE_DIR
      FileUtils.mkdir_p(dir, mode: 0700) rescue nil
    
      begin
        File.chmod(0700, dir) if (File.stat(dir).mode & 0777) != 0700
      rescue StandardError
        nil
      end

      previous_umask = File.umask(0o077)

       begin
         tmp = File.join(
           dir,
           "state.tmp.#{$$}.#{Thread.current.object_id}"
         )

         flags = File::WRONLY | File::CREAT | File::TRUNC
         flags |= File::NOFOLLOW if File.const_defined?(:NOFOLLOW)

         File.open(tmp, flags, 0600) do |file|
           file.write(JSON.dump(state_hash))
           file.flush
           file.fsync
         end

         File.rename(tmp, Config::STATE_FILE)
       rescue StandardError => e
         File.delete(tmp) rescue nil if tmp && File.exist?(tmp)
         Logger.error("Erreur d'écriture sécurisée du fichier d'état : #{e.message}")
       ensure
         File.umask(previous_umask) unless previous_umask.nil?
       end
    end

    def self.load_current_state
      path = Config::STATE_FILE
      return {} unless File.exist?(path) || File.symlink?(path)
      stat = File.lstat(path)
      return {} unless stat.file? && !stat.symlink?
      return {} unless (stat.mode & 0o077).zero?
      return {} if stat.size > 65_536

      parsed = JSON.parse(File.read(path))
      parsed.is_a?(Hash) ? parsed : {}
    rescue StandardError => e
      Logger.error("Erreur de lecture du fichier d'état : #{e.message}")
      {}
    end

    def self.trace_and_log(current_flag, current_color, ip, country, isp)
      previous_state = load_current_state

      current_state = {
        'flag'      => current_flag,
        'color'     => current_color,
        'ip'        => ip,
        'country'   => country,
        'isp'       => isp,
        'timestamp' => Time.now.iso8601
      }

      if previous_state && !previous_state.empty? && previous_state['flag'] != current_flag
        sys_proof = capture_system_proof
        log_message = "ALERT: CHANGEMENT DE FLAG DÉTECTÉ ! " \
                      "[Ancien: #{previous_state['flag']} (#{previous_state['ip']})] -> " \
                      "[Nouveau: #{current_flag} (#{ip})] | FAI: #{isp} | " \
                      "PREUVE SYSTÈME: #{sys_proof}"

        Logger.error(log_message)
      end

      save_current_state(current_state)
    end

    def self.capture_system_proof
      route_out = Infrastructure::CommandExecutor.run('/sbin/route', '-n', 'get', 'default')[:stdout]
      iface_match = route_out.match(/interface:\s*([a-zA-Z0-9]+)/)
      active_iface = iface_match ? iface_match[1] : 'Inconnu'

      ifconfig_out = Infrastructure::CommandExecutor.run('/sbin/ifconfig')[:stdout]
      utun_active = ifconfig_out.scan(/utun\d+/).uniq.join(',')
      utun_status = utun_active.empty? ? "Aucune" : utun_active

      "[Route par défaut: #{active_iface} | Interfaces VPN actives: #{utun_status}]"
    rescue StandardError => e
      "[Erreur capture preuve: #{e.message}]"
    end
  end

  module Infrastructure
    class CommandExecutor
      # PATH déterministe : outils système par chemin absolu ; PATH enfant =
      # répertoires système en tête, puis reste (outils tiers vpnb, tor...).
      SYSTEM_PATH = '/usr/bin:/bin:/usr/sbin:/sbin'.freeze
      SYSTEM_TOOLS = {
        'scutil' => '/usr/sbin/scutil',
        'ifconfig' => '/sbin/ifconfig',
        'route' => '/sbin/route',
        'dig' => '/usr/bin/dig',
        'netstat' => '/usr/sbin/netstat',
        'lsof' => '/usr/sbin/lsof',
        'ps' => '/bin/ps',
        'pfctl' => '/sbin/pfctl',
        'sw_vers' => '/usr/bin/sw_vers',
        'systemextensionsctl' => '/usr/bin/systemextensionsctl'
      }.freeze

      # Remplace le nom nu d'un outil système par son chemin absolu, s'il existe.
      def self.resolve_command(cmd_args, exists: nil)
        exists ||= ->(path) { File.executable?(path) }
        args = Array(cmd_args).dup
        tool = args.first
        if tool.is_a?(String) && SYSTEM_TOOLS.key?(tool) && exists.call(SYSTEM_TOOLS[tool])
          args[0] = SYSTEM_TOOLS[tool]
        end
        args
      end

      def self.child_env(base_path = ENV['PATH'])
        extra = base_path.to_s.split(File::PATH_SEPARATOR).reject(&:empty?)
        { 'PATH' => (SYSTEM_PATH.split(File::PATH_SEPARATOR) + extra).uniq.join(File::PATH_SEPARATOR) }
      end

      def self.run(*cmd_args, timeout: Config::TIMEOUT_SLOW)
        stdout_str = ''
        stderr_str = ''
        status = nil
        timed_out = false
        readers = []

        Open3.popen3(child_env, *resolve_command(cmd_args)) do |stdin, stdout, stderr, wait_thr|
          stdin.close
          # Tampon hors du thread : un `kill` après timeout ne doit pas
          # jeter la sortie déjà lue (thread.value lève alors ThreadError).
          captured = [+'', +'']
          readers = [stdout, stderr].each_with_index.map do |io, index|
            Thread.new do
              begin
                while (chunk = io.read(16_384))
                  captured[index] << chunk
                end
              rescue IOError, Errno::EBADF
                # Flux fermé pendant le nettoyage.
              rescue StandardError => e
                VPNChecker::Logger.error("CommandExecutor reader thread error: #{e.class} - #{e.message}")
              end
            end
          end

          # Attendre le processus, pas les lecteurs (les pipes sont drainés
          # en continu, évitant le blocage stderr/stdout plein).
          unless wait_thr.join([timeout.to_f, 0.01].max)
            timed_out = true
            terminate_process(wait_thr)
          end

          status = wait_thr.value unless wait_thr.alive?

          # Un descendant peut hériter un descripteur : joins bornés, cleanup borné.
          readers.each { |thread| thread.join(1.5) }
          if readers.any?(&:alive?)
            close_streams(stdout, stderr)
            readers.each { |thread| thread.join(0.5) }
          end
          readers.each do |thread|
            next unless thread.alive?
            thread.kill
            thread.join(0.1)
          end

          stdout_str = captured[0].to_s
          stderr_str = captured[1].to_s
        ensure
          close_streams(stdin, stdout, stderr)
        end

        if timed_out
          Logger.log_timeout('CommandExecutor', "Commande: #{cmd_args.join(' ')} (#{timeout}s)")
          return { stdout: stdout_str, stderr: stderr_str.empty? ? 'Timeout' : "Timeout: #{stderr_str}", success: false }
        end

        {
          stdout: stdout_str,
          stderr: stderr_str,
          success: status ? status.success? : false
        }
      rescue StandardError => e
        Logger.error("Erreur d'exécution système : #{e.message}")
        { stdout: stdout_str.to_s, stderr: e.message, success: false }
      end

      def self.terminate_process(wait_thr)
        return unless wait_thr.alive?

        Process.kill('TERM', wait_thr.pid) rescue nil
        return if wait_thr.join(0.25)

        Process.kill('KILL', wait_thr.pid) rescue nil if wait_thr.alive?
        wait_thr.join(0.5)
      rescue Errno::ESRCH
        wait_thr.join(0.1)
      end
      private_class_method :terminate_process

      def self.close_streams(*streams)
        streams.compact.each do |stream|
          begin
            stream.close unless stream.closed?
          rescue IOError, Errno::EBADF
            # Déjà fermé pendant la fin normale ou le nettoyage.
          end
        end
      end
      private_class_method :close_streams

      def self.safe_run(*cmd_args, timeout: Config::TIMEOUT_SLOW)
        run(*cmd_args, timeout: timeout)
      end
    end

    class FirewallChecker

      # API historique conservée : true / false / :unauthorized.
      def self.rules_ok?
        check_result[:firewall_status]
      end

      # Contrat additif : :firewall_status reprend la valeur historique de rules_ok?.
      def self.check_result
        info = CommandExecutor.safe_run('pfctl', '-s', 'info', timeout: Config::TIMEOUT_FAST)
        evaluate(
          info,
          -> { CommandExecutor.safe_run('pfctl', '-sr', timeout: Config::TIMEOUT_FAST) },
          -> { CommandExecutor.safe_run('ifconfig', '-l', timeout: Config::TIMEOUT_FAST)[:stdout].to_s }
        )
      rescue Errno::EACCES
        pf_result(:unauthorized, state: :unknown, confidence: 0, detected: nil, severity: :unknown,
                  reason: 'Accès refusé à pfctl : état du pare-feu PF non vérifiable.',
                  evidence: ['Errno::EACCES'])
      rescue StandardError => e
        Logger.error("Vérification PF : #{e.message}")
        pf_result(false, state: :error, confidence: 0, detected: nil, severity: :unknown,
                  reason: 'Erreur interne vérification PF ; statut « non sécurisé » conservé.',
                  evidence: ["error: #{e.class.name}"], error: e.class.name, unknown: true)
      end

      # Logique pure : providers appelés paresseusement, même ordre qu'avant.
      def self.evaluate(info, rules_provider, ifaces_provider)
        unless info[:success]
          return pf_result(:unauthorized, state: :unknown, confidence: 0, detected: nil, severity: :unknown,
                           reason: 'pfctl -s info a échoué (droits/commande indisponible) : état PF non vérifiable.',
                           evidence: ['pfctl -s info: échec'], unknown: true)
        end

        unless info[:stdout].to_s.match?(/Status:\s+Enabled/i)
          return pf_result(false, state: :warning, confidence: 80, detected: false, severity: :unknown,
                           reason: 'PF désactivé (pfctl -s info) : aucun blocage hors tunnel appliqué.',
                           evidence: ['pf: statut différent de Enabled'])
        end

        rules = rules_provider.call
        unless rules[:success]
          return pf_result(:unauthorized, state: :unknown, confidence: 0, detected: nil, severity: :unknown,
                           reason: 'pfctl -sr a échoué (droits/commande indisponible) : règles PF non vérifiables.',
                           evidence: ['pfctl -sr: échec'], unknown: true)
        end

        vpn_ifaces = ifaces_provider.call.to_s.split.grep(/\A(?:utun|tun|tap|wg|ppp)\d*\z/i)
        if vpn_ifaces.empty?
          return pf_result(false, state: :not_applicable, confidence: 80, detected: nil, severity: :none,
                           reason: 'Aucune interface tunnel : blocage hors tunnel non évaluable.',
                           evidence: ['interfaces_tunnel: aucune'])
        end

        active_rules = rules[:stdout].to_s
        protected_by = vpn_ifaces.find do |iface|
          active_rules.lines.any? do |line|
            line.match?(/\bblock\b.*\bout\b.*!\s*#{Regexp.escape(iface)}\b/i)
          end
        end

        if protected_by
          # Indice seulement : anchors non inspectés, coupure non testée.
          # :firewall_status conserve true (historique), état normalisé :unknown.
          pf_result(true, state: :unknown, confidence: 35, detected: true, severity: :unknown,
                    reason: "Règle PF de blocage hors de #{protected_by} détectée, mais protection non validée (anchors et coupure VPN non testés).",
                    evidence: ["pf: règle block out hors #{protected_by}", 'protection_effective: non_verifiee'],
                    unknown: true)
        else
          pf_result(false, state: :warning, confidence: 70, detected: false, severity: :unknown,
                    reason: 'PF actif sans règle de blocage hors tunnel visible dans pfctl -sr ; une référence anchor ne révèle pas son contenu, et la protection effective reste non vérifiée.',
                    evidence: ['pf: statut Enabled', 'pf: aucune règle block hors tunnel visible dans le jeu principal', 'anchors: contenu non vérifié', "interfaces_tunnel: #{vpn_ifaces.join(',')}"])
        end
      end

      def self.pf_result(firewall_status, state:, confidence:, reason:, evidence: [], detected: nil, severity: nil, **extra)
        VPNChecker::Detectors::BaseDetector.normalize_result(
          {
            firewall_status: firewall_status, state: state, confidence: confidence,
            evidence: evidence, reason: reason, detected: detected, severity: severity
          }.merge(extra)
        )
      end
    end

    module NetTools
      module_function

      # TCP/443 : indicateur IP plus représentatif que TCP/53, sans preuve absolue.
      TEST_HOSTS = VPNChecker::Config::PING_HOSTS.map { |h| [h, 443] }.freeze

      def internet?(hosts: TEST_HOSTS, connector: nil)
        connect = connector || lambda do |host, port|
          Socket.tcp(host, port, connect_timeout: Config::TIMEOUT_TCP) { true }
        end
        Array(hosts).any? do |host, port|
          begin
            !!connect.call(host, port)
          rescue StandardError => e
            Logger.log_timeout("NetTools.internet?", "Échec test TCP #{host}:#{port}") if e.is_a?(Timeout::Error) || e.is_a?(Errno::ETIMEDOUT)
            false
          end
        end
      end
    end

    class SecureDiskCache
      class << self
        def get_cache_dir
          dir = VPNChecker::Config::CACHE_DIR
          FileUtils.mkdir_p(dir, mode: 0700) rescue nil
          dir
        end

        def invalid_value?(val)
          return true if val.nil?
          str = val.to_s.gsub(/[\u00A0\u2000-\u200B\u202F\uFEFF]/, ' ').strip
          invalid_values = %w[Non\ détectée Non\ vérifiable Inconnu Aucune Unknown].freeze
          str.empty? || invalid_values.any? { |v| str.include?(v) }
        end

        def read_json(path, ttl:)
          return nil unless VPNChecker::ENABLE_CACHE
          return nil if File.symlink?(path)
          return nil unless File.file?(path)

          stat = File.stat(path)
          return nil unless stat.file?
          # Les caches sont privés à l'utilisateur : aucune permission groupe/autres.
          return nil unless (stat.mode & 0o077).zero?

          raw = File.read(path)
          payload = JSON.parse(raw)
          return nil unless payload.is_a?(Hash)

          timestamp = Integer(payload['timestamp']) rescue nil
          return nil unless timestamp && timestamp.positive?

          age = Time.now.to_i - timestamp
          return nil if age.negative? || age > ttl

          payload['data']
        rescue StandardError => e
          Logger.warn("Cache disque invalide #{path}: #{e.message}")
          nil
        end

        def write_json(path, data)
          return data unless VPNChecker::ENABLE_CACHE

          tmp = nil
          dir = File.dirname(path)

          FileUtils.mkdir_p(dir, mode: 0700)

          payload = JSON.generate(
            'timestamp' => Time.now.to_i,
            'data' => data
          )

          # Fichier temporaire exclusif : pas d'écrasement, refus des symlinks.
          flags = File::WRONLY | File::CREAT | File::EXCL
          flags |= File::NOFOLLOW if File.const_defined?(:NOFOLLOW)

          5.times do
            candidate = "#{path}.tmp.#{$$}.#{Thread.current.object_id}.#{rand(1_000_000)}"

            begin
              File.open(candidate, flags, 0600) do |file|
                tmp = candidate
                file.write(payload)
                file.flush
                file.fsync
              end
              break
            rescue Errno::EEXIST
              next
            end
          end

          raise IOError, 'Impossible de créer le fichier temporaire du cache' unless tmp

          File.rename(tmp, path)
          tmp = nil
          data
        rescue StandardError => e
          File.delete(tmp) rescue nil if tmp && File.exist?(tmp)
          Logger.warn("Erreur écriture cache disque #{path}: #{e.message}")
          data
        end

        def purge_all!
          FileUtils.rm_rf(get_cache_dir)
        end
      end
    end

    class AdaptiveLRUCache
      def initialize(capacity = 50)
        @capacity = capacity
        @store = {}
        @mutex = Mutex.new
      end

      def fetch(key, ttl: 60)
        return yield unless VPNChecker::ENABLE_CACHE

        now = Time.now.to_i
        @mutex.synchronize do
          if @store.key?(key)
            exp, val = @store.delete(key)
            if exp > now
              @store[key] = [exp, val]
              return val
            end
          end
        end

        val = yield
        return val unless VPNChecker::ENABLE_CACHE

        @mutex.synchronize do
          @store.delete(key)
          @store[key] = [now + ttl, val]
          @store.shift while @store.size > @capacity
        end
        val
      end

      def get(key)
        return nil unless VPNChecker::ENABLE_CACHE
        now = Time.now.to_i
        @mutex.synchronize do
          if @store.key?(key)
            exp, val = @store.delete(key)
            if exp > now
              @store[key] = [exp, val]
              return val
            end
          end
        end
        nil
      end

      def set(key, val, ttl: 60)
        return val unless VPNChecker::ENABLE_CACHE
        now = Time.now.to_i
        @mutex.synchronize do
          @store[key] = [now + ttl, val]
          @store.shift if @store.size > @capacity
        end
        val
      end
    end

    class NetstatSnapshot
      IGNORE_PORTS = [22, 53, 80, 443, 631].freeze
      DOQ_PORTS = [784, 853, 8853].freeze
      # DoH often runs on 443 (ignored), 8443, 5053, 8053, 1053, 4433
      DOH_PORTS = [8443, 5053, 8053, 1053, 4433].freeze

      attr_reader :open_ports

      def initialize(raw_output)
        @raw_output = raw_output.to_s
        ports_list = parse_open_ports

        @has_dot = ports_list.any? { |p| p[:port] == 853 }
        @has_doq = ports_list.any? { |p| DOQ_PORTS.include?(p[:port]) }
        @has_doh = ports_list.any? { |p| DOH_PORTS.include?(p[:port]) }
        @has_stun = ports_list.any? { |p| [3478, 3479, 19302].include?(p[:port]) }

        @open_ports = ports_list.freeze
      end

      def dot?; @has_dot; end
      def doq?; @has_doq; end
      def doh?; @has_doh; end
      def stun_service_detected?; @has_stun; end

      # false si netstat n'a rien renvoyé (échec / délai) : liste vide ≠ aucun port.
      def available?
        !@raw_output.strip.empty?
      end

      private

      def parse_open_ports
        ports = {}
        @raw_output.lines.each do |line|
          next unless line.include?('LISTEN')
          parts = line.split
          addr = parts[3] || ''
          port = addr.split('.').last.to_i
          port = addr.split(':').last.to_i if port == 0
          next unless port > 0 && !IGNORE_PORTS.include?(port)

          bind = bind_scope(addr)
          entry = ports[port]
          if entry.nil?
            ports[port] = { command: 'LISTEN', port: port, bind: bind, address: addr }
          elsif bind == :all && entry[:bind] != :all
            # Un même port écouté en loopback ET sur toutes les interfaces est exposé.
            ports[port] = entry.merge(bind: :all, address: addr)
          end
        end
        ports.values
      rescue StandardError => e
        Logger.warn("NetstatSnapshot parsing failed: #{e.message}")
        []
      end

      # :all (toutes interfaces), :loopback (local uniquement), :interface (adresse précise).
      def bind_scope(addr)
        host = addr.to_s.sub(/[.:]\d+\z/, '')
        if host == '*' || host == '0.0.0.0' || host == '::'
          :all
        elsif host.start_with?('127.') || host == '::1' || host == 'localhost'
          :loopback
        else
          :interface
        end
      end
    end

    # Attribution des processus : :process ajouté seulement si colonne `pid`
    # (ou `process:pid`) reconnue dans l'en-tête `netstat -anv`.
    class PortProcessResolver
      # { recognized: Boolean, listeners: { port => { pid:, name: } } }
      # Format non reconnu ≠ aucune écoute : table vide ne prouve rien.
      def self.parse_listeners_with_status(text)
        pid_column = nil
        process_column = nil
        recognized = false
        mapping = {}

        text.to_s.each_line do |line|
          tokens = line.split
          next if tokens.empty?

          if tokens.first == 'Proto'
            header = line.gsub('Local Address', 'Local_Address').gsub('Foreign Address', 'Foreign_Address').split
            pid_column = header.index('pid')
            process_column = pid_column ? nil : header.index { |token| token.start_with?('process') }
            recognized = true if pid_column || process_column
            next
          end

          next unless line.include?('LISTEN') && (pid_column || process_column)

          addr = tokens[3].to_s
          port = addr.split('.').last.to_i
          port = addr.split(':').last.to_i if port.zero?
          next unless port > 0

          pid = nil
          name = nil
          if pid_column
            raw = tokens[pid_column].to_s
            pid = raw.to_i if raw.match?(/\A\d+\z/)
          else
            match = tokens[process_column].to_s.match(/\A(.+):(\d+)\z/)
            if match
              name = match[1]
              pid = match[2].to_i
            end
          end
          next if pid.nil?

          mapping[port] ||= { pid: pid, name: name }
        end
        { recognized: recognized, listeners: mapping }
      end

      # => { port => { pid: Integer, name: String|nil } }
      def self.parse_listeners(text)
        parse_listeners_with_status(text)[:listeners]
      end

      # => { pid => nom court } d'après `ps -p ... -o pid=,comm=`
      def self.parse_ps(text)
        names = {}
        text.to_s.each_line do |line|
          match = line.match(/\A\s*(\d+)\s+(.+?)\s*\z/)
          names[match[1].to_i] = File.basename(match[2]) if match
        end
        names
      end

      # { port => 'nom' | :unidentified | :no_listener } ; :no_listener = table lue
      # et reconnue, aucune écoute TCP (UDP non couvert). Hash vide sinon : aucune
      # affirmation.
      def self.listener_status(ports, netstat_runner: nil, ps_runner: nil)
        wanted = Array(ports).uniq
        return {} if wanted.empty?

        netstat_runner ||= lambda do
          CommandExecutor.run('/usr/sbin/netstat', '-anv', '-p', 'tcp', timeout: Config::TIMEOUT_SLOW)
        end
        ps_runner ||= lambda do |pids|
          CommandExecutor.run('/bin/ps', '-p', pids.join(','), '-o', 'pid=,comm=', timeout: Config::TIMEOUT_FAST)
        end

        netstat = netstat_runner.call
        return {} unless netstat[:success]

        table = parse_listeners_with_status(netstat[:stdout])
        return {} unless table[:recognized]

        listeners = table[:listeners]
        pids = wanted.map { |port| listeners.dig(port, :pid) }.compact.uniq
        names = {}
        unless pids.empty?
          ps = ps_runner.call(pids)
          names = parse_ps(ps[:stdout]) if ps[:success]
        end

        wanted.each_with_object({}) do |port, status|
          info = listeners[port]
          status[port] = if info.nil?
                           :no_listener
                         else
                           info[:name] || names[info[:pid]] || :unidentified
                         end
        end
      rescue StandardError => e
        Logger.warn("PortProcessResolver#listener_status: #{e.class}")
        {}
      end

      # Format `lsof -nP -iTCP -sTCP:LISTEN` ; retour { port => [owners...] }.
      # lsof échappe les octets non imprimables (\\x20 = espace).
      def self.decode_lsof_name(value)
        value.to_s.gsub(/(?:\\x\h\h)+/) do |match|
          match.scan(/\h\h/).map(&:hex).pack('C*').force_encoding(Encoding::UTF_8).scrub('?')
        end
      rescue StandardError
        value.to_s
      end

      def self.parse_lsof_listeners(text)
        result = Hash.new { |hash, key| hash[key] = [] }
        text.to_s.each_line do |line|
          next if line.start_with?('COMMAND')
          tokens = line.strip.split
          next if tokens.size < 9
          command = decode_lsof_name(tokens[0])
          pid = tokens[1].to_i
          type = tokens[4]
          name = tokens[-1] == '(LISTEN)' ? tokens[-2] : tokens[-1]
          next unless pid.positive? && type.to_s.start_with?('IPv')
          next unless line.include?('(LISTEN)')
          match = name.match(/\A(.+):(\d+)\z/)
          next unless match
          address = match[1]
          port = match[2].to_i
          host = address.sub(/^\[(.*)\]$/, '\1')
          bind_detail = if host == '*' && type == 'IPv4' || host == '0.0.0.0'
                          :wildcard_ipv4
                        elsif host == '*' && type == 'IPv6' || host == '::'
                          :wildcard_ipv6
                        elsif host == '127.0.0.1'
                          :loopback_ipv4
                        elsif host == '::1'
                          :loopback_ipv6
                        else
                          :interface
                        end
          bind = %i[wildcard_ipv4 wildcard_ipv6].include?(bind_detail) ? :all :
                 (%i[loopback_ipv4 loopback_ipv6].include?(bind_detail) ? :loopback : :interface)
          result[port] << { pid: pid, process: command, family: type, address: address,
                            bind: bind, bind_detail: bind_detail, endpoint: name }
        end
        result.each_value { |owners| owners.uniq! { |owner| [owner[:pid], owner[:family], owner[:endpoint]] } }
        result
      rescue StandardError => e
        Logger.warn("PortProcessResolver#parse_lsof_listeners: #{e.class}")
        {}
      end

      # Analyse `lsof -nP -i` (TCP/UDP) ; propriété = PID affiché, pas le client amont.
      def self.parse_lsof_network_sockets(text)
        sockets = []
        text.to_s.each_line do |line|
          tokens = line.strip.split
          next if tokens.empty? || tokens.first == 'COMMAND' || tokens.size < 9
          pid = tokens[1].to_s.to_i
          family = tokens[4]
          next unless pid.positive? && %w[IPv4 IPv6].include?(family)
          # Format lsof : ... IPv4 DEVICE SIZE/OFF NODE TCP|UDP NAME [STATE]
          proto_index = tokens.index { |token| %w[TCP UDP].include?(token) }
          next unless proto_index && tokens[proto_index + 1]
          protocol = tokens[proto_index]
          endpoint = tokens[proto_index + 1]
          state = tokens[proto_index + 2].to_s[/\(([^)]+)\)/, 1]
          local, remote = endpoint.split('->', 2).map(&:strip)
          local ||= endpoint
          parse_endpoint = lambda do |value|
            match = value.to_s.match(/\A(?:\[([^\]]+)\]|(.+)):(\d+|\*)\z/)
            match && { host: (match[1] || match[2]), port: (match[3] == '*' ? nil : match[3].to_i) }
          end
          local_ep = parse_endpoint.call(local)
          next unless local_ep
          remote_ep = remote ? parse_endpoint.call(remote) : nil
          command = decode_lsof_name(tokens[0])
          owner = command.downcase.include?('littlesnitch') ||
                  command.downcase.include?('networkextension') ?
                    :network_extension : :process
          dns_class = if local_ep[:port] == 53 || remote_ep&.dig(:port) == 53
                        :dns_classic_socket
                      elsif local_ep[:port] == 443 || remote_ep&.dig(:port) == 443
                        :port_443_protocol_unknown
                      else
                        :other
                      end
          sockets << {
            pid: pid, process: command, family: family, protocol: protocol,
            local: local, local_host: local_ep[:host], local_port: local_ep[:port],
            remote: remote, remote_host: remote_ep && remote_ep[:host],
            remote_port: remote_ep && remote_ep[:port], state: state,
            bind: (local_ep[:host] == '*' || local_ep[:host] == '0.0.0.0' || local_ep[:host] == '::' ? :all : ((local_ep[:host].start_with?('127.') || local_ep[:host] == '::1') ? :loopback : :interface)),
            owner_class: owner, dns_class: dns_class
          }
        end
        sockets
      rescue StandardError => e
        Logger.warn("PortProcessResolver#parse_lsof_network_sockets: #{e.class}")
        []
      end

      # Échec/lecture partielle lsof ≠ absence de sockets (fréquent sans root).
      def self.lsof_collection_status(result, parsed_count: nil)
        return :unavailable unless result.is_a?(Hash) && result[:success]
        stdout = result[:stdout].to_s
        stderr = result[:stderr].to_s
        return :permission_limited if stderr.match?(/operation not permitted|permission denied|not permitted/i)
        lines = stdout.lines.map(&:strip).reject(&:empty?)
        return :empty if lines.empty? || (lines.size == 1 && lines.first.start_with?('COMMAND'))
        return :incomplete if parsed_count == 0 || !lines.first.start_with?('COMMAND')
        :observed
      rescue StandardError
        :unavailable
      end

      # Parse une sortie `dig` sans lancer de commande. AD = marqueur DNSSEC
      # (indépendant du chiffrement amont).
      def self.parse_dig_result(text)
        source = text.to_s
        status = source[/\bstatus:\s*([A-Z]+)/i, 1]
        flags = source[/\bflags:\s*([^;]+)/i, 1].to_s.split
        query_time = source[/;;\s*Query time:\s*(\d+)\s*msec/i, 1]
        server = source[/;;\s*SERVER:\s*([^\s]+)/i, 1]
        timeout = source.match?(/connection timed out|no servers could be reached|communications error/i)
        rrsig_present = source.match?(/\bRRSIG\b/i)
        answer_count = source[/\bANSWER:\s*(\d+)/i, 1]
        {
          responded: !status.nil?, status: status,
          noerror: status == 'NOERROR',
          timeout: timeout,
          outcome: status ? (status == 'NOERROR' ? :noerror : (status == 'REFUSED' ? :refused : (status == 'SERVFAIL' ? :servfail : :dns_error))) : (timeout ? :timeout : :no_response),
          dnssec_ad: flags.include?('ad'), rrsig_present: rrsig_present,
          answer_count: answer_count && answer_count.to_i,
          flags: flags,
          query_time_ms: query_time && query_time.to_i,
          server: server,
          encrypted_upstream: nil
        }
      rescue StandardError
        { responded: false, status: nil, noerror: false, timeout: false,
          outcome: :no_response, dnssec_ad: nil, rrsig_present: false,
          answer_count: nil, flags: [], query_time_ms: nil, server: nil, encrypted_upstream: nil }
      end

      def self.enrich(ports, netstat_runner: nil, ps_runner: nil, lsof_runner: nil)
        return ports if ports.nil? || ports.empty?

        # lsof = source de référence (conserve propriétaires/endpoints). Si un
        # runner netstat est injecté, ne pas lancer lsof pour garder le test isolé.
        use_lsof = !lsof_runner.nil? || netstat_runner.nil?
        if use_lsof
          lsof_runner ||= lambda do
            CommandExecutor.run('/usr/sbin/lsof', '-nP', '-iTCP', '-sTCP:LISTEN', timeout: Config::TIMEOUT_SLOW)
          end
          lsof = lsof_runner.call
        else
          lsof = { success: false, stdout: '', stderr: 'lsof ignoré : netstat_runner injecté' }
        end
        if lsof[:success]
          by_port = parse_lsof_listeners(lsof[:stdout])
          return ports.map do |entry|
            owners = Array(by_port[entry[:port]])
            next entry if owners.empty?
            binds = owners.map { |owner| owner[:bind] }
            # Wildcard l'emporte sur loopback ; tous les propriétaires restent visibles.
            bind = binds.include?(:all) ? :all : (binds.uniq.size == 1 ? binds.first : :interface)
            unique_processes = owners.map { |owner| owner[:process] }.uniq
            unique_pids = owners.map { |owner| owner[:pid] }.uniq
            entry.merge(
              bind: bind,
              owners: owners,
              process: unique_processes.size == 1 ? unique_processes.first : nil,
              pid: unique_pids.size == 1 ? unique_pids.first : nil,
              attribution: unique_processes.size > 1 ? :multiple_owners : :single_owner
            )
          end
        end

        # Repli netstat si lsof indisponible : un propriétaire par port, comme avant.
        netstat_runner ||= lambda do
          CommandExecutor.run('/usr/sbin/netstat', '-anv', '-p', 'tcp', timeout: Config::TIMEOUT_SLOW)
        end
        ps_runner ||= lambda do |pids|
          CommandExecutor.run('/bin/ps', '-p', pids.join(','), '-o', 'pid=,comm=', timeout: Config::TIMEOUT_FAST)
        end
        netstat = netstat_runner.call
        return ports unless netstat[:success]
        listeners = parse_listeners(netstat[:stdout])
        pids = ports.map { |entry| listeners.dig(entry[:port], :pid) }.compact.uniq
        names = {}
        unless pids.empty?
          ps = ps_runner.call(pids)
          names = parse_ps(ps[:stdout]) if ps[:success]
        end
        ports.map do |entry|
          info = listeners[entry[:port]]
          next entry unless info
          name = info[:name] || names[info[:pid]]
          name ? entry.merge(process: name, pid: info[:pid], attribution: :legacy_single_owner) : entry
        end
      rescue StandardError => e
        Logger.warn("PortProcessResolver: #{e.class}")
        ports
      end
    end

    # Source déclarée « VPN Bypass » (GeiserX/VPN-Bypass) : Adresses routées hors tunnel,
    # déclarées par vpnb status. Route hôte
    # correspondante = exception intentionnelle (indiscernable d'une fuite sans
    # cette source). Échec CLI -> ensemble vide, verdict inchangé (UNKNOWN).
    class VPNBypassSource
      CLI_CANDIDATES = [
        '/usr/local/bin/vpnb',
        '/Applications/VPN Bypass.app/Contents/MacOS/vpnb',
        File.expand_path('~/Applications/VPN Bypass.app/Contents/MacOS/vpnb'),
        '/Applications/Utilities/ Applications X/Réseaux:Sécurité/VPN Bypass.app/Contents/MacOS/vpnb'
      ].freeze
      CACHE_TTL = 30

      class << self
        def cache
          @cache ||= AdaptiveLRUCache.new
        end

        def declared_addresses(runner: nil)
          cache.fetch('vpnb_declared', ttl: CACHE_TTL) do
            runner ||= lambda do
              cli = resolve_cli
              Logger.debug("VPNBypassSource: CLI #{cli ? cli.join(' ') : 'introuvable'}")
              if cli
                json_result = CommandExecutor.safe_run(*cli, 'routes.active', '--json', timeout: Config::TIMEOUT_FAST)
                json_result[:success] ? json_result :
                  CommandExecutor.safe_run(*cli, 'routes.active', timeout: Config::TIMEOUT_FAST)
              else
                { stdout: '', success: false }
              end
            end
            result = runner.call
            addresses = result[:success] ? extract_active_route_addresses(force_utf8(result[:stdout])) : [].freeze
            Logger.debug("VPNBypassSource: #{result[:success] ? addresses.size : 'échec'} adresse(s) de routes actives")
            addresses
          end
        end

        # CLI présente + exceptions annoncées ≠ routage réel prouvé.
        def status(runner: nil)
          cache.fetch('vpnb_status', ttl: CACHE_TTL) do
            cli = resolve_cli
            unless cli
              next({ state: :not_detected, count: 0, addresses: [].freeze }.freeze)
            end

            # 1,5 s (TIMEOUT_SLOW) au lieu de 1,0 s + UNE relance avant UNKNOWN ;
            # raison conservée dans :status_error (nuance textuelle, pas emoji).
            runner ||= lambda do
              result = CommandExecutor.safe_run(*cli, '--json', 'status', timeout: Config::TIMEOUT_SLOW)
              result = CommandExecutor.safe_run(*cli, 'status', '--json', timeout: Config::TIMEOUT_SLOW) unless result[:success]
              if result[:success]
                result
              else
                Logger.warn("VPNBypassSource: 'status --json' sans réponse (#{result[:stderr].to_s.split("\n").first}) — une relance.")
                CommandExecutor.safe_run(*cli, 'status', '--json', timeout: Config::TIMEOUT_SLOW)
              end
            end
            result = runner.call
            unless result[:success]
              Logger.warn("VPNBypassSource: échec de la commande 'status --json' de la CLI (#{result[:stderr].to_s.split("\n").first}).")
              # v6.3.1 : la sortie d'erreur JSON est lue pour en extraire le code.
              next({ state: :unknown, status_error: :command_failed,
                     error_code: error_envelope(force_utf8(result[:stdout])) || error_envelope(force_utf8(result[:stderr])),
                     timed_out: plugin_timeout?(result),
                     count: 0, addresses: [].freeze }.freeze)
            end

            # v5.9.2 : sous xbar (sans LANG/LC_ALL => US-ASCII), la sortie
            # `status --json` (UTF-8) levait ArgumentError au match?.
            # Normalisation UTF-8 (scrub) AVANT tout parse/match/interpolation.
            output = force_utf8(result[:stdout])
            parsed_status = parse_status(output)
            if parsed_status[:state] == :unknown
              # Décision k : JSON invalide ou ok:false -> UNKNOWN + alerte,
              # aucun repli sur le format texte 5.5.2.
              Logger.warn("VPNBypassSource: sortie 'status --json' illisible (#{parsed_status[:parse_error]}) — état non vérifiable, pas de repli sur l'ancien format texte.")
            end

            # Lignes error/alert/warning de la CLI tracées via Logger, verdict inchangé.
            output.each_line do |line|
              Logger.warn("VPNBypassSource CLI Notice: #{line.strip}") if line.match?(/\b(error|alert|warning)\b/i)
            end

            active_result = CommandExecutor.safe_run(*cli, 'routes.active', '--json', timeout: Config::TIMEOUT_FAST)
            active_result = CommandExecutor.safe_run(*cli, 'routes.active', timeout: Config::TIMEOUT_FAST) unless active_result[:success]
            active_output = force_utf8(active_result[:stdout])
            active_addresses = active_result[:success] ? extract_active_route_addresses(active_output) : [].freeze
            parsed_status.merge(active_route_count: active_addresses.size).freeze
          rescue StandardError => e
            # ArgumentError sous xbar observé (log 19:07:36) : message + pile
            # tracés. Verdict inchangé : UNKNOWN.
            Logger.warn("VPNBypassSource status: #{e.class}: #{e.message} — #{e.backtrace.to_a.first}")
            { state: :unknown, status_error: :internal_error,
              error_class: e.class.name,
              count: 0, addresses: [].freeze }.freeze
          end
        end

        # Normalisation UTF-8 (retag + scrub des octets invalides). Sous xbar sans
        # LANG, Ruby étiquette en US-ASCII et match?/parse lève ArgumentError.
        # Méthode pure : l'encodage seul est corrigé, jamais le contenu.
        def force_utf8(text)
          str = text.to_s.dup
          str = str.force_encoding(Encoding::UTF_8) unless str.encoding == Encoding::UTF_8
          str.scrub.freeze
        end

        # Analyse pure de `vpnb status --json` (app 6.0.5, schemaVersion 2).
        # JSON invalide / ok:false / result absent -> :unknown, aucun repli
        # 5.5.2 (décision k). Clé `firewall:` lue si exposée ; absente en
        # 6.0.5 -> nil. schemaVersion hors [1, 2] -> format_unverified,
        # libellé 🟡 « format non vérifié ».
        KNOWN_STATUS_SCHEMAS = [1, 2].freeze

        def parse_status(output)
          parsed = begin
            JSON.parse(output.to_s)
          rescue JSON::ParserError, StandardError
            return { state: :unknown, parse_error: :invalid_json,
                     count: 0, addresses: [].freeze }.freeze
          end
          unless parsed.is_a?(Hash) && parsed['ok'] == true
            return { state: :unknown, parse_error: :envelope_not_ok,
                     error_code: error_envelope(output),
                     count: 0, addresses: [].freeze }.freeze
          end
          result = parsed['result']
          unless result.is_a?(Hash)
            return { state: :unknown, parse_error: :missing_result,
                     count: 0, addresses: [].freeze }.freeze
          end

          schema_version = result['schemaVersion']
          unless schema_version.is_a?(Integer) && KNOWN_STATUS_SCHEMAS.include?(schema_version)
            return { state: :unknown, parse_error: :unsupported_schema,
                     schema_version: schema_version,
                     format_unverified: true,
                     count: 0, addresses: [].freeze }.freeze
          end

          runtime = result['runtime']
          routes = result['routes']
          unless runtime.is_a?(Hash) && routes.is_a?(Array) &&
                 routes.all? { |route| route.is_a?(Hash) }
            return { state: :unknown, parse_error: :invalid_structure,
                     count: 0, addresses: [].freeze }.freeze
          end

          route_count = runtime['enforcedRouteCount']
          unless route_count.is_a?(Integer) && route_count >= 0
            return { state: :unknown, parse_error: :invalid_route_count,
                     count: 0, addresses: [].freeze }.freeze
          end

          default_id = result['defaultRouteId']
          active_route = routes.find { |route| route['id'].is_a?(String) && route['id'] == default_id }
          active_profile = active_route && active_route['name'].is_a?(String) ? active_route['name'] : nil
          tri = lambda do |key|
            value = runtime[key]
            value == true ? 'true' : (value == false ? 'false' : nil)
          end

          {
            state: :detected,
            count: route_count,
            addresses: [].freeze,
            mode: result['mode'].is_a?(String) ? result['mode'] : nil,
            enforcing: tri.call('enforcing'),
            route_count: route_count,
            engine_state: engine_label(runtime['flowEngine']),
            active_profile: active_profile,
            firewall_state: runtime['firewall']&.to_s,
            vpn_interface: runtime['vpnInterface'].is_a?(String) ? runtime['vpnInterface'] : nil,
            vpn_type: runtime['vpnType'].is_a?(String) ? runtime['vpnType'] : nil,
            vpn_connected: tri.call('vpnConnected'),
            helper_ready: tri.call('helperReady'),
            helper_state: runtime['helperState'].is_a?(String) ? runtime['helperState'] : nil,
            app_version: runtime['appVersion'].is_a?(String) ? runtime['appVersion'] : nil,
            # Kill-switch détecté par l'app (includeAllNetworks/enforceRoutes) :
            # routes sans effet, enforcing=false forcé. Pause : routage suspendu.
            kill_switch: runtime['killSwitch'].is_a?(Array) && !runtime['killSwitch'].empty? ? runtime['killSwitch'].map(&:to_s).freeze : nil,
            paused: tri.call('paused'),
            schema_version: schema_version,
            format_unverified: false
          }.freeze
        end

        # Délai dépassé PAR LE PLUGIN : CommandExecutor.run renvoie stderr « Timeout »
        # (ou « Timeout: … ») et success false ; aucune sortie JSON n'a été reçue.
        def plugin_timeout?(result)
          result.is_a?(Hash) && result[:success] == false && result[:stderr].to_s.start_with?('Timeout')
        end

        # Enveloppe d'erreur de la CLI (fixture réelle 2026-11-29 :
        # {"error":{"code":"timeout","message":"..."},"ok":false,"v":1}).
        # Retourne le code SI c'est un jeton simple, sinon nil. Le message libre
        # n'est jamais repris. Information seulement.
        def error_envelope(output)
          parsed = JSON.parse(output.to_s)
          return nil unless parsed.is_a?(Hash) && parsed['ok'] == false && parsed['error'].is_a?(Hash)
          code = parsed['error']['code']
          code.is_a?(String) && code.match?(/\A[A-Za-z0-9_.-]{1,40}\z/) ? code : nil
        rescue JSON::ParserError, StandardError
          nil
        end

        # engine : lecture typée du seul champ réellement observé (fixture réelle
        # 2026-11-29 : flowEngine {enabled:false,state:"off"}). Toute autre forme
        # -> nil, jamais déduite. Information, sans effet sur score/verdict.
        def engine_label(raw)
          return nil unless raw.is_a?(Hash)
          enabled = raw['enabled']
          state = raw['state']
          return nil unless enabled == true || enabled == false
          return nil unless state.is_a?(String) && state.match?(/\A[A-Za-z0-9_.-]{1,32}\z/)
          "flowEngine #{state}, enabled=#{enabled}"
        end

        WHY_TIMEOUT = 8.0
        WHY_MAX_CONSECUTIVE_ERRORS = 2
        WHY_HOST_PATTERN = /\A[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?\z/.freeze

        # Analyse pure de `vpnb --json why <domaine>` (fixture réelle 2026-11-29).
        # JSON invalide / ok:false / result.why absent / structure inattendue
        # -> :unknown. Les champs sont recopiés tels quels (texte ou nil) ;
        # aucun verdict n'est calculé ici.
        def parse_why(output)
          parsed = nil
          begin
            parsed = JSON.parse(output.to_s)
          rescue JSON::ParserError, StandardError
            return { state: :unknown, parse_error: :invalid_json }.freeze
          end
          unless parsed.is_a?(Hash) && parsed['ok'] == true
            return { state: :unknown, parse_error: :envelope_not_ok,
                     error_code: error_envelope(output) }.freeze
          end
          result = parsed['result']
          why = result.is_a?(Hash) ? result['why'] : nil
          return { state: :unknown, parse_error: :missing_why }.freeze unless why.is_a?(Hash)

          checks_raw = why['checks']
          unless why['host'].is_a?(String) && checks_raw.is_a?(Array) &&
                 checks_raw.all? { |item| item.is_a?(Hash) }
            return { state: :unknown, parse_error: :invalid_structure }.freeze
          end

          text = lambda { |hash, key| hash[key].is_a?(String) && !hash[key].empty? ? hash[key] : nil }
          checks = checks_raw.map do |item|
            {
              address: text.call(item, 'address'),
              interface: text.call(item, 'interface'),
              route_interface: text.call(item, 'routeInterface'),
              gateway: text.call(item, 'gateway'),
              source_address: text.call(item, 'sourceAddress'),
              answer: text.call(item, 'answer'),
              verdict: text.call(item, 'verdict'),
              latency_ms: item['latencyMs'].is_a?(Numeric) ? item['latencyMs'].to_f : nil
            }.freeze
          end.freeze
          control = why['control'].is_a?(Hash) ? why['control'] : {}
          addresses = why['addresses'].is_a?(Array) ? why['addresses'].select { |item| item.is_a?(String) } : []

          {
            state: :detected,
            host: why['host'],
            entry: text.call(why, 'entry'),
            match: text.call(why, 'match'),
            mode: text.call(why, 'mode'),
            expected: text.call(why, 'expected'),
            verdict: text.call(why, 'verdict'),
            summary: text.call(why, 'summary'),
            routed_destination: text.call(why, 'routedDestination'),
            can_add: why['canAdd'] == true ? true : (why['canAdd'] == false ? false : nil),
            addresses: addresses.freeze,
            checks: checks,
            control_interface: text.call(control, 'interface'),
            control_answer: text.call(control, 'answer')
          }.freeze
        end

        # Lecture du plugin, indépendante du verdict amont : seule la route
        # attendue « physical » est fixturée ; tout le reste = non interprété.
        # Retourne [:consistent | :anomaly | :unknown, libellé].
        def why_cross_check(meta)
          return [:unknown, 'CLI VPN Bypass non détectée'] if meta[:state] == :not_detected
          unless meta[:state] == :detected
            if meta[:error_code]
              return [:unknown, "VPN Bypass a répondu par une erreur (#{meta[:error_code]}) — état non vérifiable"]
            end
            if meta[:timed_out]
              return [:unknown, "délai plugin dépassé (#{WHY_TIMEOUT.to_i} s) : aucune réponse reçue de VPN Bypass — état non vérifiable"]
            end
            return [:unknown, "réponse illisible (#{meta[:parse_error]})"]
          end

          checks = meta[:checks].to_a
          return [:unknown, 'aucune vérification de chemin fournie'] if checks.empty?
          unless meta[:expected] == 'physical'
            expected = VPNChecker::Helpers.clean_str(meta[:expected], 'inconnue')
            return [:unknown, "route attendue « #{expected} » non interprétée (seule « physical » est fixturée)"]
          end
          if checks.any? { |check| check[:interface].nil? || check[:route_interface].nil? }
            return [:unknown, 'interface de sortie non fournie']
          end
          tunnel_checks = checks.select { |check| tunnel_check?(check) }
          unless tunnel_checks.empty?
            return [:anomaly, "#{tunnel_checks.size}/#{checks.size} adresse(s) sortent par un tunnel (utun) alors que la route physique est annoncée — anomalie à expliquer"]
          end
          unless checks.all? { |check| check[:interface] == check[:route_interface] }
            return [:anomaly, 'interface de sortie ≠ interface de la route — anomalie à expliquer']
          end
          [:consistent, 'sortie par une interface physique, conforme à la route physique annoncée (instantané, pas une preuve de protection)']
        end

        def tunnel_check?(check)
          check[:interface].to_s.start_with?('utun') || check[:route_interface].to_s.start_with?('utun')
        end

        # :present / :absent / :unknown : adresse d'un contrôle dans routes.active.
        # Liste absente/vide ou adresse illisible -> :unknown (jamais « absente »
        # par défaut).
        def address_route_state(declared, address)
          return :unknown unless declared.is_a?(Array) && !declared.empty? && address.is_a?(String)
          begin
            IPAddr.new(address)
          rescue IPAddr::InvalidAddressError, ArgumentError
            return :unknown
          end
          declared?(declared, address) ? :present : :absent
        end

        def why_report_lines(meta, cross, host, declared = nil)
          clean = lambda { |value, fallback = '?'| VPNChecker::Helpers.clean_str(value, fallback) }
          icon = { consistent: '✅', anomaly: '⚠️', unknown: '⚪' }[cross[0]] || '⚪'
          lines = ["#{icon} #{clean.call(host)} — #{cross[1]}"]
          return lines unless meta[:state] == :detected

          routed_note = meta[:routed_destination] ? " • adresse routée (why) : #{clean.call(meta[:routed_destination])}" : ''
          lines << "   entrée: #{clean.call(meta[:entry])} • correspondance: #{clean.call(meta[:match])} • mode: #{clean.call(meta[:mode])} • attendu: #{clean.call(meta[:expected])}#{routed_note}"
          meta[:checks].each do |check|
            latency = check[:latency_ms] ? " • #{check[:latency_ms].round(1)} ms" : ''
            route_state = address_route_state(declared, check[:address])
            route_note = route_state == :unknown ? '' : " • routes.active : #{route_state == :present ? 'présente' : 'absente'}"
            lines << "   #{clean.call(check[:address])} → #{clean.call(check[:interface])} (route #{clean.call(check[:route_interface])}) via #{clean.call(check[:gateway])} • réponse: #{clean.call(check[:answer])}#{latency} • verdict amont: #{clean.call(check[:verdict])}#{route_note}"
          end
          tunnel_checks = meta[:checks].select { |check| tunnel_check?(check) }
          if cross[0] == :anomaly && !tunnel_checks.empty?
            states = tunnel_checks.map { |check| address_route_state(declared, check[:address]) }
            unless states.all? { |state| state == :unknown }
              lines << "   corrélation routes.active : #{states.count(:absent)} adresse(s) sortie(s) par le tunnel absente(s) de routes.active, #{states.count(:present)} présente(s) (corrélation observée, cause non prouvée)"
            end
          end
          if meta[:control_interface] || meta[:control_answer]
            lines << "   témoin: #{clean.call(meta[:control_interface])} • réponse: #{clean.call(meta[:control_answer])}"
          end
          lines << "   verdict amont (why) : #{clean.call(meta[:verdict])} — affiché tel quel, jamais repris par le plugin"
          lines
        end

        # Action explicite (jamais au rafraîchissement) : `vpnb --json why <hôte>`.
        # runner injectable pour les tests ; hôte validé (pas d'option possible).
        def why(domain, runner: nil)
          host = domain.to_s.strip.downcase
          return { state: :unknown, parse_error: :invalid_host }.freeze unless host.match?(WHY_HOST_PATTERN)

          unless runner
            cli = resolve_cli
            return { state: :not_detected, parse_error: :cli_missing }.freeze unless cli
            runner = lambda do
              first = CommandExecutor.safe_run(*cli, '--json', 'why', host, timeout: WHY_TIMEOUT)
              if first[:stdout].to_s.strip.empty? && error_envelope(force_utf8(first[:stderr])).nil?
                CommandExecutor.safe_run(*cli, 'why', host, '--json', timeout: WHY_TIMEOUT)
              else
                first
              end
            end
          end
          result = runner.call
          output = force_utf8(result[:stdout])
          # Enveloppe d'erreur JSON éventuellement émise sur stderr (code seul exploité).
          output = force_utf8(result[:stderr]) if output.to_s.strip.empty? && error_envelope(force_utf8(result[:stderr]))
          if output.to_s.strip.empty?
            return { state: :unknown, parse_error: :command_failed, timed_out: plugin_timeout?(result) }.freeze
          end
          parse_why(output)
        end

        # Contexte affiché par why-check : VPN Bypass applique-t-il le contournement ?
        # Retourne [lignes, explique]. « explique » vrai = l'état annoncé par
        # `status` rend cohérentes des sorties par le tunnel. Information seule.
        def why_context(vpnb_status)
          return [[], false] unless vpnb_status.is_a?(Hash)
          unless vpnb_status[:state] == :detected
            return [['contexte : état de VPN Bypass non lisible (status) — écarts non interprétables'], false]
          end
          reasons = []
          reasons << 'enforcing=false' if vpnb_status[:enforcing] == 'false'
          reasons << 'helper non prêt' if vpnb_status[:helper_ready] == 'false'
          reasons << '0 route appliquée' if vpnb_status[:route_count] == 0
          reasons << 'routing en pause' if vpnb_status[:paused] == 'true'
          reasons << 'kill-switch VPN annoncé' if vpnb_status[:kill_switch]
          return [[], false] if reasons.empty?
          [["contexte : VPN Bypass n'applique pas le contournement (#{reasons.join(', ')}) : une sortie par le tunnel est cohérente avec cet état"], true]
        end

        # declared : :fetch (défaut) lit routes.active une fois (lecture seule) sauf
        # si un runner est injecté (tests : aucune commande) ; tableau d'IPAddr ou
        # nil injectables. Liste vide/illisible = corrélation inconnue.
        def run_why_check(domain = nil, runner: nil, declared: :fetch, vpnb_status: :fetch)
          declared = (runner ? nil : declared_addresses) if declared == :fetch
          vpnb_status = (runner ? nil : status) if vpnb_status == :fetch
          requested = domain.to_s.strip
          hosts = requested.empty? ? VPNChecker::TRUSTED_WHITELIST : [requested.downcase]
          lines = ["🔬 Analyse croisée vpnb why — #{hosts.size} site(s), lecture seule"]
          if declared.is_a?(Array) && !declared.empty?
            lines << "routes.active lu : #{declared.size} destination(s) annoncée(s) (corrélation par adresse)"
          end
          context_lines, context_explains = why_context(vpnb_status)
          lines.concat(context_lines)
          lines << '---'
          tally = Hash.new(0)
          flagged = []
          consecutive_errors = 0
          interrupted = nil
          hosts.each_with_index do |host, index|
            meta = why(host, runner: runner)
            cross = why_cross_check(meta)
            tally[cross[0]] += 1
            flagged << host if cross[0] == :anomaly
            lines.concat(why_report_lines(meta, cross, host, declared))
            consecutive_errors = (meta[:error_code] || meta[:timed_out]) ? consecutive_errors + 1 : 0
            remaining = hosts.size - index - 1
            if consecutive_errors >= WHY_MAX_CONSECUTIVE_ERRORS && remaining.positive?
              interrupted = "Interrompu après #{WHY_MAX_CONSECUTIVE_ERRORS} erreurs consécutives de VPN Bypass (#{meta[:error_code] || 'délai dépassé'}) : #{remaining} site(s) non testé(s)."
              break
            end
          end
          lines << '---'
          lines << "Bilan : #{tally[:consistent]} cohérent(s), #{tally[:anomaly]} anomalie(s) à expliquer, #{tally[:unknown]} non vérifiable(s)."
          lines << "À examiner : #{flagged.join(', ')}" unless flagged.empty?
          lines << interrupted if interrupted
          if context_explains && !flagged.empty?
            lines << 'Lecture : écarts cohérents avec un contournement non appliqué (voir contexte) ; relancer why-check après activation de VPN Bypass.'
          end
          lines << 'Observation ponctuelle ; aucun effet sur le score ni sur les verdicts du plugin.'
          lines
        end

        # Résolution CLI : chemins du bundle, puis symlink Homebrew dans le PATH.
        def resolve_cli
          candidates = CLI_CANDIDATES.dup
          ENV.fetch('PATH', '').split(File::PATH_SEPARATOR).each do |dir|
            candidates << File.join(dir, 'vpnb')
          end
          candidates.each do |path|
            next unless path.include?(File::SEPARATOR)
            return [path] if File.executable?(path)
          end
          nil
        end

        # Extraction agnostique : seules les adresses (IP ou CIDR) du texte.
        def extract_addresses(text)
          tokens = []
          text.to_s.scan(/(?:#{Config::IPV4_PATTERN}|#{Config::IPV6_PATTERN})(?:\/\d{1,3})?/) do
            tokens << Regexp.last_match(0)
          end
          tokens.uniq.map do |token|
            begin
              IPAddr.new(token)
            rescue IPAddr::InvalidAddressError, ArgumentError
              nil
            end
          end.compact.uniq(&:to_string).freeze
        end

        # `routes.active` : JSON {result:{activeRoutes:[...]}} ; destination
        # seule = route annoncée. gateway/source restent du contexte.
        # Repli texte pour anciennes versions ; parser compatible Ruby 2.6.
        def extract_active_route_addresses(text)
          raw = text.to_s
          destinations = nil
          begin
            parsed = JSON.parse(raw)
            if parsed.is_a?(Hash) && parsed['ok'] == true &&
               parsed['result'].is_a?(Hash) && parsed['result']['activeRoutes'].is_a?(Array)
              destinations = parsed['result']['activeRoutes'].map do |entry|
                entry['destination'] if entry.is_a?(Hash) && entry['destination'].is_a?(String)
              end.compact
            end
          rescue JSON::ParserError, StandardError
            destinations = nil
          end

          if destinations
            return destinations.map do |destination|
              begin
                IPAddr.new(destination)
              rescue IPAddr::InvalidAddressError, ArgumentError
                nil
              end
            end.compact.uniq(&:to_string).freeze
          end

          raw.each_line.each_with_object([]) do |line, addresses|
            destination = line.strip[/\A(?:#{Config::IPV4_PATTERN}|#{Config::IPV6_PATTERN})(?:\/\d{1,3})?/]
            begin
              addresses << IPAddr.new(destination) if destination
            rescue IPAddr::InvalidAddressError, ArgumentError
              next
            end
          end.uniq(&:to_string).freeze
        end

        def declared?(addresses, destination)
          return false if addresses.nil? || addresses.empty?
          begin
            addr = IPAddr.new(destination.to_s)
          rescue IPAddr::InvalidAddressError, ArgumentError
            return false
          end
          addresses.any? { |declared| declared.include?(addr) }
        end

        # État PF local : :enabled, :disabled ou nil. « Statut différent de
        # Enabled » = seul témoignage non ambigu de PF désactivé ; les autres
        # états sont postérieurs à ce contrôle (PF actif, blocage incertain).
        def pf_local_state(pf_result)
          return nil unless pf_result.is_a?(Hash) && !pf_result.empty?
          return nil if %i[unknown error].include?(pf_result[:state])

          evidence = Array(pf_result[:evidence]).map(&:to_s)
          return :disabled if evidence.any? { |item| item.include?('pf: statut différent de Enabled') }
          return :enabled if %i[ok not_applicable warning].include?(pf_result[:state])
          nil
        end

        # Recoupement pare-feu (v5.8.5) : vpnb (firewall:) vs PF local ; chaîne
        # d'affichage ou nil. AFFICHAGE SEUL, verdict/score inchangés (décision g).
        def pf_cross_check(vpnb_status, pf_result)
          announced = vpnb_status.to_h[:firewall_state].to_s.downcase.strip
          return nil if announced.empty?
          announced_on  = announced.match?(/\A(?:on|enabled|active|true|yes|1)\z/)
          announced_off = announced.match?(/\A(?:off|disabled|inactive|false|no|0)\z/)
          return nil unless announced_on || announced_off

          local = pf_local_state(pf_result)
          return nil if local.nil?

          if (announced_on && local == :enabled) || (announced_off && local == :disabled)
            announced_on ? 'ℹ️ Pare-feu : VPN Bypass et PF local annoncent tous deux un pare-feu actif (cohérent, verdict et score inchangés)'
                          : 'ℹ️ Pare-feu : VPN Bypass et PF local annoncent tous deux un pare-feu inactif (cohérent, verdict et score inchangés)'
          else
            "⚠️ Divergence pare-feu : VPN Bypass annonce #{announced_on ? 'actif' : 'inactif'}, PF local paraît #{local == :enabled ? 'actif' : 'inactif'} (à vérifier ; verdict et score inchangés)"
          end
        end
      end
    end

    class RouteSnapshot
      attr_reader :direct_host_routes

      def initialize(raw_output)
        @raw_output = raw_output.to_s
    
        @vpn_route_override = @raw_output.lines.any? do |line|
          route = line.to_s.strip
          next false if route.empty? || route.include?('fe80::')
          route.match?(/^(?:0\/1|128\/1|default)\s+/) && route.match?(/\b(?:utun|tun|ppp|wg|tap)\d*\b/i)
        end

        @unprotected_default_route = @raw_output.lines.any? do |line|
          route = line.to_s.strip
          route.start_with?('default ') && route.match?(/\ben\d+\b/) && !route.match?(/\b(?:blackhole|reject)\b/i)
        end

        all_host_routes = @raw_output.lines.each_with_object([]) do |line, routes|
          route = line.to_s.strip
          next unless route.match?(/\bUGHS\d*\b/)
          next if route.match?(/\b(?:utun|tun|tap|ppp|wg|lo0)\d*\b/i)
          destination = route.split.first
          next if destination.nil? || destination == 'default'
          routes << destination
        end.uniq

        # Tolérance de 1 route hôte (ex: passerelle VPN directe)
        @direct_host_routes = (all_host_routes.size <= 1) ? [] : all_host_routes.freeze
      end

      # RouteSnapshot = source unique des infos de routage de SystemSnapshot.
      def vpn_route_override?; @vpn_route_override; end
      def unprotected_default_route?; @unprotected_default_route; end

      def routes
        @raw_output.lines.map(&:strip).reject(&:empty?)
      end

      def relevant_entries
        routes.select do |line|
          line.match?(/\b(?:default|0\/1|128\/1)\b/i) ||
            line.match?(/\b(?:utun|tun|tap|ppp|wg)\d*\b/i) ||
            line.match?(/\bUGHS\d*\b/i) ||
            line.match?(/\b(?:blackhole|reject)\b/i)
        end
      end

      def vpn_tunnel_active?
        vpn_route_override? || routes.any? { |line| line.match?(/\b(?:utun|tun|tap|ppp|wg)\d*\b/i) }
      end

      def find_physical_default_gateway
        line = routes.find do |entry|
          entry.match?(/^default\s+/i) &&
            entry.match?(/\ben\d+\b/i) &&
            !entry.match?(/\b(?:blackhole|reject)\b/i)
        end
        line && line.split[1]
      end

      # Blackhole quelconque ≠ route par défaut bloquée ; exiger un préfixe par
      # défaut + blackhole/reject. Signal de configuration, pas un test de fuite.
      def has_default_block_route?
        routes.any? do |line|
          default_destination = line.match?(/(?:^|\s)(?:default|0\.0\.0\.0\/0|\:\:\/0)(?:\s|$)/i)
          blocking_route = line.match?(/\b(?:blackhole|reject)\b/i)
          default_destination && blocking_route
        end
      end
    end

    class SystemSnapshot
      CACHE_TTL = 5

      def initialize(cache: nil)
        @cache = cache || AdaptiveLRUCache.new
        @snapshot_data = nil
      end

      def direct_host_routes
        refresh!
        @snapshot_data[:route_snap].direct_host_routes
      end

      def refresh!
        @snapshot_data ||= if VPNChecker::ENABLE_CACHE
                             @cache.fetch('system_snapshot', ttl: CACHE_TTL) { collect_snapshot_data }
                           else
                             collect_snapshot_data
                           end
      end

      def collect_snapshot_data
        # Parallélisation des appels système indépendants (ifconfig, netstat,
        # route, scutil, ps) : réduit le temps de blocage sans changer les
        # sorties (les replis fetch_ifconfig/fetch_netstat sont conservés).
        threads = {}
        threads[:ifconfig]   = Thread.new { fetch_ifconfig }
        threads[:netstat]    = Thread.new { fetch_netstat }
        threads[:route]      = Thread.new { fetch_default_route }
        threads[:scutil_dns] = Thread.new { CommandExecutor.run('scutil', '--dns')[:stdout].to_s }
        threads[:netstat_an] = Thread.new { CommandExecutor.safe_run('netstat', '-anp', 'tcp', timeout: 0.5)[:stdout] }
        threads[:processes]  = Thread.new { parse_processes }

        results = threads.transform_values(&:value)

        ifconfig   = results[:ifconfig]
        netstat    = results[:netstat]
        route      = results[:route]
        route_snap = RouteSnapshot.new(netstat)
        # `scutil --dns` relu à chaque exécution : un cache (180 s) ne voyait
        # pas un changement de configuration DNS.
        scutil_dns = results[:scutil_dns]

        all_interfaces = ifconfig
          .to_s
          .scan(/^([a-zA-Z0-9\-]+):/i)
          .flatten
          .uniq

        vpn_interfaces = detect_vpn_interfaces_from(all_interfaces, route_snap)
        netstat_an     = results[:netstat_an]
        processes      = results[:processes]

        {
          ifconfig: ifconfig,
          scutil_dns: scutil_dns,
          netstat_rn: netstat,
          route_default: route,
          route_snap: route_snap,
          ps_procs: processes, # Hash { pid => nom } (Array accepté par les détecteurs)
          ps_available: !processes.empty?,
          default_interface: parse_default_interface(route),
          default_gateway: parse_default_gateway(route),
          vpn_interfaces: vpn_interfaces,
          all_interfaces: all_interfaces,
          netstat_output: netstat_an,
          netstat_snap: NetstatSnapshot.new(netstat_an)
        }
      end

      def detect_vpn_interfaces_from(interfaces, route_snap)
        vpn_prefixes = Config::VPN_INTERFACE_PREFIXES

        route_override = route_snap.vpn_route_override?

        interfaces.select do |iface|
          name = iface.downcase
          vpn_name = vpn_prefixes.any? { |prefix| name.start_with?(prefix) } || name.include?('vpn')
          next false unless vpn_name

          if name.start_with?('utun', 'tun', 'tap', 'wg', 'ppp')
            route_override
          else
            true
          end
        end
      end

      def parse_default_interface(route_out)
        match = route_out.to_s.match(/interface:\s*([a-zA-Z0-9]+)/)
        match ? match[1] : nil
      end

      def parse_default_gateway(route_out)
        match = route_out.to_s.match(/gateway:\s*([^\s]+)/)
        match ? match[1] : nil
      end

      def vpn_route_override?
        refresh!
        @snapshot_data[:route_snap].vpn_route_override?
      end

      def unprotected_default_route?
        refresh!
        @snapshot_data[:route_snap].unprotected_default_route?
      end

      def ipv6_interface_active?
        refresh!
        @snapshot_data[:ifconfig].to_s.scan(/inet6\s+([0-9a-f:]+)/i).flatten.any? do |ip|
          begin
            addr = IPAddr.new(ip)
            next false unless addr.ipv6?
            next false if addr.loopback? || addr.link_local? || addr.private?
            (addr.to_i & 0xfe00_0000_0000_0000_0000_0000_0000_0000) !=
              0xfc00_0000_0000_0000_0000_0000_0000_0000
          rescue IPAddr::InvalidAddressError, ArgumentError
            false
          end
        end
      end

      def vpn_ipv6_interface?
        refresh!
        data = @snapshot_data
        data[:vpn_interfaces].any? { |iface| interface_has_global_ipv6?(data[:ifconfig], iface) }
      end

      def interface_has_global_ipv6?(ifconfig_output, interface)
        block = ifconfig_output.to_s.split(/^(?=[a-zA-Z0-9._-]+:)/).find { |chunk| chunk.start_with?("#{interface}:") }
        return false unless block
        block.scan(/inet6\s+([0-9a-fA-F:]+)/i).flatten.any? do |ip|
          addr = IPAddr.new(ip)
          # Exclure link-local, loopback, et ULA (fc00::/7)
          is_ula = (addr.to_i & 0xfe00_0000_0000_0000_0000_0000_0000_0000 == 0xfc00_0000_0000_0000_0000_0000_0000_0000)
          addr.ipv6? && !addr.link_local? && !addr.loopback? && !addr.private? && !is_ula
        rescue IPAddr::InvalidAddressError, ArgumentError
          false
        end
      end

      def primary_interface
        refresh!
        @snapshot_data[:default_interface]
      end

      def default_gateway
        refresh!
        @snapshot_data[:default_gateway]
      end

      def vpn_active?
        refresh!
        !@snapshot_data[:vpn_interfaces].empty? || vpn_route_override?
      end

      def netstat_snap
        refresh!
        @snapshot_data[:netstat_snap]
      end

      # method_missing conservé pour compat ; nouveaux détecteurs : API explicite.
      def routing_table
        refresh!
        @snapshot_data[:route_snap]
      end

      def routes
        refresh!
        @snapshot_data[:route_snap].routes
      end

      def method_missing(name, *args)
        data = refresh!
        data.key?(name) ? data[name] : super
      end

      def respond_to_missing?(method_name, include_private = false)
        refresh!.key?(method_name) || super
      end

      private

      def fetch_ifconfig
        res = CommandExecutor.safe_run('ifconfig', '-a')
        return res[:stdout] if res[:success] && !res[:stdout].empty?
        CommandExecutor.safe_run('networksetup', '-listallhardwareports')[:stdout]
      end

      def fetch_netstat
        res = CommandExecutor.safe_run('netstat', '-rn')
        return res[:stdout] if res[:success] && !res[:stdout].empty?
        CommandExecutor.safe_run('route', '-n', 'get', 'default')[:stdout]
      end

      def fetch_default_route
        CommandExecutor.safe_run('route', '-n', 'get', 'default')[:stdout]
      end

      # Deux essais : un échec isolé de `ps` ≠ « aucun processus ».
      # => Hash { pid => nom court } : corrélation port/processus sans relance `ps`.
      def parse_processes
        2.times do
          res = CommandExecutor.safe_run('ps', '-A', '-o', 'pid=,comm=', timeout: Config::TIMEOUT_FAST)[:stdout].to_s
          next if res.strip.empty?

          names = {}
          res.lines.each do |l|
            match = l.match(/\A\s*(\d+)\s+(.+?)\s*\z/)
            names[match[1].to_i] = File.basename(match[2]).downcase if match
          end
          return names unless names.empty?
        end
        Logger.warn('ps -A : liste des processus indisponible après 2 essais')
        {}
      end
    end
    
    # v6.1.9 : parsing hôte/port et garde loopback pour les sondes DNS.
    module NetEndpoint
      DIG_TAIL = ['+time=2', '+tries=1', '+noall', '+comments', '+answer', '+stats'].freeze

      module_function

      def valid_port?(value)
        value.to_s.match?(/\A\d{1,5}\z/) && value.to_i.between?(1, 65_535)
      end

      # => [hôte, port] ; hôte sans crochets ni zone (%en0) ; port Integer ou nil.
      # [nil, nil] si l'entrée est illisible. Un IPv6 nu (plusieurs « : »)
      # n'a jamais de port implicite.
      def split_host_port(value)
        text = value.to_s.strip
        return [nil, nil] if text.empty?

        if text.start_with?('[')
          match = text.match(/\A\[([^\]\s]+)\](?::(\d+))?\z/)
          return [nil, nil] unless match
          return [nil, nil] if match[2] && !valid_port?(match[2])

          return [match[1].split('%').first, match[2] && match[2].to_i]
        end

        case text.count(':')
        when 0
          [text, nil]
        when 1
          host, port = text.split(':', 2)
          return [nil, nil] if host.to_s.empty? || !valid_port?(port)

          [host, port.to_i]
        else
          [text.split('%').first, nil]
        end
      end

      def loopback_host?(host)
        text = host.to_s.strip.downcase
        return true if text == 'localhost'

        IPAddr.new(text).loopback?
      rescue StandardError
        false
      end

      def same_family?(first, second)
        IPAddr.new(first.to_s).ipv4? == IPAddr.new(second.to_s).ipv4?
      rescue StandardError
        false
      end

      # -b (adresse source) : jamais vers une cible loopback, adresse valide,
      # même famille que la cible.
      def bind_allowed?(target_host, bind_ip)
        bind = bind_ip.to_s.strip
        return false if bind.empty? || loopback_host?(target_host)

        IPAddr.new(bind)
        same_family?(target_host, bind)
      rescue StandardError
        false
      end

      def dig_command(host, port, name, bind_ip: nil)
        command = ['dig', "@#{host}", '-p', port.to_s]
        command += ['-b', bind_ip.to_s.strip] if bind_allowed?(host, bind_ip)
        command + [name, 'A'] + DIG_TAIL
      end
    end

    # v6.1.9 : secours if_index -> nom d'interface via `ifconfig -v`.
    module InterfaceIndex
      module_function

      # { 6 => 'en1', 16 => 'utun10' } : « en1: flags=… » + « index 6 » sur
      # la même ligne ou une suivante du bloc.
      def parse(text)
        map = {}
        current = nil
        text.to_s.each_line do |line|
          header = line.match(/\A([A-Za-z][A-Za-z0-9._-]*):\s+flags=/)
          current = header[1] if header
          next unless current

          match = line.match(/\bindex:?\s+(\d+)\b/)
          next unless match

          map[match[1].to_i] ||= current
          current = nil
        end
        map
      rescue StandardError
        {}
      end
    end

    # Contexte `scutil --nwi` : strictement indicatif, sans chemin des paquets,
    # ne modifie aucun verdict.
    module NetworkInfo
      module_function

      def parse_nwi(text)
        result = { ipv4: [], ipv6: [], ipv4_none: false, ipv6_none: false,
                   ipv4_reach: nil, ipv6_reach: nil, interfaces: [], recognized: false }
        section = nil
        current = nil
        text.to_s.each_line do |raw|
          stripped = raw.strip
          if stripped.match?(/\AIPv4 network interface information/i)
            section = :ipv4
            current = nil
            result[:recognized] = true
          elsif stripped.match?(/\AIPv6 network interface information/i)
            section = :ipv6
            current = nil
            result[:recognized] = true
          elsif (match = stripped.match(/\ANetwork interfaces:\s*(.*)\z/i))
            result[:interfaces] = match[1].split
            section = nil
            current = nil
          elsif section && stripped.match?(/\ANo IPv[46] states found/i)
            result[section == :ipv4 ? :ipv4_none : :ipv6_none] = true
          elsif section && (match = stripped.match(/\AREACH\s*:\s*flags\s+0x\h+\s*\(([^)]*)\)/))
            result[section == :ipv4 ? :ipv4_reach : :ipv6_reach] = match[1]
          elsif section && (match = stripped.match(/\A(\S+)\s*:\s*flags\s*:\s*0x\h+\s*\(([^)]*)\)/))
            current = { name: match[1], flags: match[2].split(',').map(&:strip), reach: nil }
            result[section] << current
          elsif section && current && (match = stripped.match(/\Areach\s*:\s*0x\h+\s*\(([^)]*)\)/))
            current[:reach] = match[1].split(',').map(&:strip)
          end
        end
        result
      rescue StandardError
        { ipv4: [], ipv6: [], ipv4_none: false, ipv6_none: false, ipv4_reach: nil,
          ipv6_reach: nil, interfaces: [], recognized: false }
      end
    end

    class AdvancedDNSResolver
      # if_index_runner : lambda -> texte `ifconfig -v` (injectable en test ;
      # appelé seulement si scutil ne nomme pas une interface).
      def initialize(snapshot, if_index_runner: nil)
        @snapshot = snapshot
        @if_index_runner = if_index_runner
      end

      # Un résultat par endpoint (rôle) ; processus du port local au mieux
      # (netstat -anv + ps) ; port absent du résultat = aucune affirmation.
      def prove_dns_paths(dns_servers, process_lookup: nil)
        process_lookup ||= lambda do |ports|
          # lsof relie endpoint loopback -> PID et inventorie les sockets
          # distants ; n'attribue pas une transaction DNS particulière.
          lsof = CommandExecutor.run('/usr/sbin/lsof', '-nP', '-i', timeout: Config::TIMEOUT_SLOW)
          if lsof[:success]
            sockets = PortProcessResolver.parse_lsof_network_sockets(lsof[:stdout])
            wanted = Array(ports).map(&:to_i)
            listeners = sockets.select do |socket|
              wanted.include?(socket[:local_port]) &&
                (socket[:local_host].to_s.start_with?('127.') || socket[:local_host] == '::1')
            end
            listeners.group_by { |socket| socket[:local_port] }.transform_values do |owned|
              pids = owned.map { |socket| socket[:pid] }.uniq
              processes = owned.map { |socket| socket[:process] }.uniq
              upstream = sockets.select { |socket| pids.include?(socket[:pid]) && socket[:remote_host] }
              { process: processes.join(', '), pid: pids.join(','),
                socket_status: :observed,
                upstream_sockets: upstream.map { |socket|
                  { protocol: socket[:protocol], family: socket[:family],
                    remote_host: socket[:remote_host], remote_port: socket[:remote_port],
                    local_host: socket[:local_host], local_port: socket[:local_port],
                    dns_class: socket[:dns_class] }
                }.uniq }
            end
          else
            PortProcessResolver.listener_status(
              ports,
              netstat_runner: lambda { CommandExecutor.run('/usr/sbin/netstat', '-anv', '-p', 'tcp', timeout: 0.8) },
              ps_runner: lambda { |pids| CommandExecutor.run('/bin/ps', '-p', pids.join(','), '-o', 'pid=,comm=', timeout: 0.5) }
            )
          end
        end
        expand_with_endpoints(prove_dns_paths_parallel(dns_servers), resolver_endpoints, process_lookup)
      rescue StandardError => e
        Logger.warn("AdvancedDNSResolver: #{e.class}")
        []
      end

      # v6.3.6 : un thread par serveur DNS (route -n get en parallèle) ;
      # résultats identiques à l'ancien parcours séquentiel.
      def prove_dns_paths_parallel(dns_servers)
        Array(dns_servers).map do |dns|
          Thread.new do
            unless VPNChecker.valid_ip?(dns)
              next({
                ip: dns,
                interface: nil,
                proven_secure: false,
                status: :unknown,
                reason: 'Adresse DNS invalide'
              })
            end

            # DNS loopback = relais local, pas une preuve de fuite ; amont non
            # visible via route(8).
            begin
              dns_ip = IPAddr.new(dns)
              if dns_ip.loopback?
                next({
                  ip: dns, interface: 'lo0', proven_secure: false,
                  status: :local_resolver_observed,
                  reason: 'Résolveur DNS local/loopback ; chemin DNS amont non vérifié'
                })
              end
            rescue IPAddr::InvalidAddressError, ArgumentError
              # La validation d'adresse est effectuée plus haut.
            end

            result = CommandExecutor.run(
              '/sbin/route', '-n', 'get', dns,
              timeout: Config::TIMEOUT_FAST
            )

            unless result[:success]
              next({
                ip: dns,
                interface: nil,
                proven_secure: false,
                status: :unknown,
                reason: 'Route DNS non vérifiable'
              })
            end

            iface_match = result[:stdout].to_s.match(
              /interface:\s*([a-zA-Z0-9._-]+)/
            )
            iface = iface_match && iface_match[1]

            if iface.nil? || iface.empty?
              next({
                ip: dns,
                interface: nil,
                proven_secure: false,
                status: :unknown,
                reason: 'Interface de sortie inconnue'
              })
            end

            tunnel = iface.match?(/\A(?:utun|tun|wg|ppp|tap)\d*\z/i)

            {
              ip: dns,
              interface: iface,
              proven_secure: tunnel,
              status: tunnel ? :secure_path_observed : :non_tunnel_path_observed,
              reason: tunnel ? 'Route associée à une interface tunnel' :
                         'Route non associée à une interface tunnel'
            }
          end
        end.map(&:value).compact
      rescue StandardError => e
        Logger.warn("AdvancedDNSResolver: #{e.class} - #{e.message}")
        []
      end

      # Remplace chaque preuve (une par IP) par une preuve par endpoint connu de `scutil --dns`.
      # Les adresses sans endpoint connu sont conservées telles quelles.
      def expand_with_endpoints(base_results, endpoints, process_lookup)
        loopback_ports = endpoints.select { |endpoint| loopback_ip?(endpoint[:ip]) }.map { |endpoint| endpoint[:port] }.uniq
        processes = loopback_ports.empty? ? {} : (process_lookup.call(loopback_ports) || {})

        base_results.flat_map do |result|
          matching = endpoints.select { |endpoint| endpoint[:ip] == result[:ip].to_s }
          next [result] if matching.empty?

          matching.map do |endpoint|
            decorated = result.merge(port: endpoint[:port], origin: endpoint_label(endpoint), default_resolver: endpoint[:default])
            scoped_ifaces = Array(endpoint[:ifaces]).map(&:to_s).reject(&:empty?)
            if !loopback_ip?(endpoint[:ip]) && !endpoint[:default] && Array(endpoint[:domains]).empty? &&
               !scoped_ifaces.empty? && !scoped_ifaces.include?(result[:interface].to_s)
              decorated = decorated.merge(
                status: :unknown,
                proven_secure: false,
                reason: "Résolveur scoped sur #{scoped_ifaces.join(', ')} ; route IP observée via #{result[:interface] || 'interface inconnue'}, chemin DNS effectif non vérifiable"
              )
            end
            descriptor = loopback_ip?(endpoint[:ip]) ? processes[endpoint[:port]] : nil
            case descriptor
            when String then decorated.merge(process: descriptor)
            when Symbol then decorated.merge(listener: descriptor)
            when Hash
              decorated.merge(
                process: descriptor[:process], pid: descriptor[:pid],
                socket_status: descriptor[:socket_status],
                upstream_sockets: descriptor[:upstream_sockets] || []
              )
            else decorated
            end
          end
        end
      rescue StandardError => e
        Logger.warn("AdvancedDNSResolver endpoints: #{e.class}")
        base_results
      end

      # [{ ip:, port:, default:, domains:, ifaces: }] d'après `scutil --dns`.
      def resolver_endpoints
        endpoints = []
        parse_resolver_blocks.each do |block|
          port = block[:port] || 53
          scoped = block[:section] == :scoped || block[:flags].include?('Scoped')
          block[:servers].each do |server|
            endpoint = endpoints.find { |item| item[:ip] == server && item[:port] == port }
            unless endpoint
              endpoint = { ip: server, port: port, default: false, domains: [], ifaces: [] }
              endpoints << endpoint
            end
            if scoped
              iface = block[:iface] || 'interface'
              endpoint[:ifaces] << iface unless endpoint[:ifaces].include?(iface)
              if block[:domain]
                endpoint[:domains] << block[:domain] unless endpoint[:domains].include?(block[:domain])
              end
            elsif block[:domain]
              endpoint[:domains] << block[:domain] unless endpoint[:domains].include?(block[:domain])
            else
              endpoint[:default] = true
            end
            unless scoped
              Array(block[:search_domains]).each do |domain|
                endpoint[:domains] << domain unless endpoint[:domains].include?(domain)
              end
            end
          end
        end
        endpoints
      end

      def endpoint_label(endpoint)
        parts = []
        parts << 'défaut système' if endpoint[:default]
        unless endpoint[:domains].empty?
          noun = endpoint[:domains].size > 1 ? 'domaines' : 'domaine'
          only = !endpoint[:default] && endpoint[:ifaces].empty?
          parts << "#{noun} #{endpoint[:domains].join(', ')}#{only ? ' uniquement' : ''}"
        end
        parts << "limité à #{endpoint[:ifaces].join(', ')}" unless endpoint[:ifaces].empty?
        parts.join(' ; ')
      end

      def parse_resolver_blocks
        blocks = []
        section = :default
        current = nil

        @snapshot.scutil_dns.to_s.each_line do |raw|
          line = raw.strip
          if line.start_with?('DNS configuration (for scoped queries)')
            section = :scoped
            current = nil
          elsif line.start_with?('DNS configuration')
            section = :default
            current = nil
          elsif line.match?(/\Aresolver #\d+/)
            current = { section: section, servers: [], port: nil, iface: nil, if_index: nil, flags: '', domain: nil, search_domains: [] }
            blocks << current
          elsif current
            if (match = line.match(/\Anameserver\[\d+\]\s*:\s*(\S+)/))
              current[:servers] << match[1].split('%').first
            elsif (match = line.match(/\Aport\s*:\s*(\d+)/))
              current[:port] = match[1].to_i
            elsif (match = line.match(/\Aif_index\s*:\s*(\d+)(?:\s*\(([^)]+)\))?/))
              current[:if_index] = match[1].to_i
              current[:iface] = match[2] if match[2]
            elsif (match = line.match(/\Aflags\s*:\s*(.+)\z/))
              current[:flags] = match[1]
            elsif (match = line.match(/\Asearch\s+domain\[\d+\]\s*:\s*(\S+)/))
              current[:search_domains] << match[1] unless current[:search_domains].include?(match[1])
            elsif (match = line.match(/\Adomain\s*:\s*(\S+)/))
              current[:domain] = match[1]
            end
          end
        end
        names = nil
        blocks.each do |block|
          next if block[:iface] || block[:if_index].nil?

          names ||= load_if_index_names
          resolved = names[block[:if_index]]
          block[:iface] = resolved if resolved
        end
        blocks
      end

      # Secours if_index -> nom via `ifconfig -v` si scutil ne nomme pas ; échec = aucun nom.
      def load_if_index_names
        text = if @if_index_runner
                 @if_index_runner.call
               else
                 CommandExecutor.safe_run('ifconfig', '-v', timeout: Config::TIMEOUT_FAST)[:stdout].to_s
               end
        InterfaceIndex.parse(text)
      rescue StandardError
        {}
      end

      # nameserver[0] + port du résolveur par défaut ; affichage uniquement.
      def primary_resolver_endpoint
        block = parse_resolver_blocks.find do |item|
          item[:section] == :default && item[:domain].nil? && !item[:servers].empty? &&
            !item[:flags].to_s.include?('Scoped')
        end
        return nil unless block

        { ip: block[:servers].first, port: block[:port] || 53, iface: block[:iface] }
      rescue StandardError
        nil
      end

      def loopback_ip?(ip)
        IPAddr.new(ip.to_s).loopback?
      rescue StandardError
        false
      end


      def detected_tunnel_dns
        tunnel_dns = dns_servers.find do |ip|
          ip_addr = IPAddr.new(ip) rescue nil
          ip_addr && (ip_addr.private? || ip_addr.loopback?)
        end
        return tunnel_dns if tunnel_dns

        default_gw = @snapshot.default_gateway
        gw_addr = IPAddr.new(default_gw.to_s) rescue nil
        return default_gw if gw_addr && gw_addr.private?

        nil
      end

      def dns_servers
        (@snapshot.scutil_dns || "")
          .scan(/nameserver(?:\s*\[\d+\])?\s*:\s*([0-9a-fA-F:\.]+)/)
          .flatten
          .map { |d| sanitize_ip(d) }
          .compact
          .uniq
      end

      private

      def sanitize_ip(ip)
        return nil unless VPNChecker.valid_ip?(ip)
        ip.to_s.strip
      end
    end
  end

  module Network
    class HTTPClient
      def initialize
        @circuit_breaker = VPNChecker::ServiceCircuitBreaker.new
      end

      def make_request(url_string, timeout: Config::TIMEOUT_FAST, open_timeout: Config::HTTP_OPEN_TIMEOUT, read_timeout: Config::HTTP_READ_TIMEOUT, headers: {})
        uri = URI.parse(url_string) rescue nil
        return nil unless uri && uri.host && uri.scheme == 'https'
        return nil unless uri.userinfo.nil?

        host = uri.host
        unless @circuit_breaker.allow?(host)
          Logger.warn("Circuit Breaker actif : requête ignorée pour #{host}")
          return nil
        end

        deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + [timeout.to_f, 0.01].max
        attempts = 0
        max_attempts = Config::MAX_RETRIES

        begin
          attempts += 1
          remaining = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
          raise Timeout::Error, 'deadline HTTP dépassée' if remaining <= 0

          connect_budget = [open_timeout.to_f, remaining].min
          read_budget    = [read_timeout.to_f, remaining].min

          Timeout.timeout(remaining) do
            http_opts = {
              use_ssl: true,
              open_timeout: connect_budget,
              read_timeout: read_budget,
              verify_mode: OpenSSL::SSL::VERIFY_PEER
            }
            Net::HTTP.start(uri.host, uri.port, http_opts) do |http|
              request = Net::HTTP::Get.new(uri.request_uri)
              request['User-Agent'] = "VPNChecker/#{Config::VERSION}"
              headers.to_h.each do |key, value|
                next if key.to_s.downcase == 'host'
                request[key.to_s] = value.to_s
              end
              response = http.request(request)

              if response.is_a?(Net::HTTPSuccess)
                body = response.body.to_s
                raise 'Réponse HTTP trop volumineuse' if body.bytesize > 1_048_576
                @circuit_breaker.record_success(host)
                return body
              elsif response.is_a?(Net::HTTPClientError) # 4xx
                Logger.warn("Erreur client HTTP #{response.code} pour #{uri.host} (pas de retry)")
                return nil
              else
                raise "HTTP #{response.code}"
              end
            end
          end
        rescue Timeout::Error, Net::OpenTimeout, Net::ReadTimeout, Errno::ETIMEDOUT => e
          Logger.log_timeout("HTTPClient(#{host})", "Tentative #{attempts}/#{max_attempts}: #{e.message}")
          @circuit_breaker.record_failure(host)

          if attempts < max_attempts
            remaining = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
            sleep_time = [Config::RETRY_BACKOFF_STEPS[attempts - 1] || 0.4, [remaining, 0.0].max].min
            sleep(sleep_time) if sleep_time > 0
            retry if Process.clock_gettime(Process::CLOCK_MONOTONIC) < deadline
          end
          nil
        # Extension de la gestion des erreurs non transitoires (pas de retry immédiat)
        rescue Errno::ENETUNREACH, Errno::EHOSTUNREACH, Errno::EADDRNOTAVAIL, Errno::ECONNREFUSED => e
          Logger.warn("Réseau injoignable ou refusé pour #{host} (#{e.class}) : pas de nouvel essai")
          @circuit_breaker.record_failure(host)
          nil
        rescue StandardError => e
          Logger.warn("Échec requête HTTP (#{url_string}) [Essai #{attempts}/#{max_attempts}]: #{e.message}")
          @circuit_breaker.record_failure(host)

          if attempts < max_attempts
            remaining = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
            sleep_time = [Config::RETRY_BACKOFF_STEPS[attempts - 1] || 0.4, [remaining, 0.0].max].min
            sleep(sleep_time) if sleep_time > 0
            retry if Process.clock_gettime(Process::CLOCK_MONOTONIC) < deadline
          end
          nil
        end
      end

      def get(url, timeout: Config::TIMEOUT_FAST, headers: {})
        make_request(url, timeout: timeout, headers: headers)
      end

      def parse_json_safely(raw_json)
        return {} if raw_json.nil? || raw_json.to_s.strip.empty?
        JSON.parse(raw_json)
      rescue JSON::ParserError, StandardError => e
        Logger.warn("Échec du parsing JSON: #{e.message}")
        {}
      end
    end
  end

  module Detectors
    class BaseDetector
      # ----------------------------------------------------------------------
      # CONTRAT COMMUN DES RÉSULTATS (additif)
      # state :ok|:warning|:detected|:unknown|:not_applicable|:error ;
      # confidence 0..100 ; evidence (détail d'origine conservé dans
      # :evidence_detail) ; reason ; detected true|false|nil ; severity.
      #
      # ÉTATS  : :detected (observé), :ok (contrôle fini, non observé ≠ « sécurisé »),
      # :warning (indice, gravité faible), :unknown (preuves insuffisantes/délai),
      # :not_applicable (précondition absente), :error (exception interne).
      # RÈGLES : absence de preuve ≠ « non détecté » ; champs historiques intacts,
      # ajouts seuls ; un constructeur unique pour timeout/erreur/non applicable.
      # ----------------------------------------------------------------------
      STATES        = %i[ok warning detected unknown not_applicable error].freeze
      SEVERITIES    = %i[none low medium high unknown].freeze

      attr_reader :snapshot, :http_client, :dns_resolver

      def initialize(snapshot: nil, http_client: nil, dns_resolver: nil)
        @snapshot = snapshot
        @http_client = http_client
        @dns_resolver = dns_resolver
      end

      class << self
        # Priorité : valeur historique valide > option explicite > valeur dérivée.
        # opts accepte : :state, :confidence, :evidence, :reason, :detected, :severity.
        def normalize_result(result, opts = {})
          out = result.is_a?(Hash) ? result.dup : {}

          unless out.key?(:detected)
            out[:detected] = opts.key?(:detected) ? opts[:detected] : infer_detected(out)
          end

          sev = coerce_severity(out[:severity])
          if sev.nil?
            out[:raw_severity] = out[:severity] unless out[:severity].nil?
            sev = coerce_severity(opts[:severity])
          end

          unless STATES.include?(out[:state])
            out[:raw_state] = out[:state] unless out[:state].nil?
            out[:state] = STATES.include?(opts[:state]) ? opts[:state] : derive_state(out, sev)
          end
          out[:severity] = sev || derive_severity(out)

          conf = out[:confidence]
          conf = opts[:confidence] unless conf.is_a?(Numeric)
          conf = default_confidence(out[:state]) unless conf.is_a?(Numeric)
          conf = 0 if conf.is_a?(Float) && (conf.nan? || conf.infinite?)
          out[:confidence] = [[conf.to_i, 0].max, 100].min

          out[:reason] = out[:reason].to_s
          if out[:reason].strip.empty?
            fallback = opts[:reason].to_s
            fallback = out[:message].to_s if fallback.strip.empty?
            fallback = "Aucune explication fournie par le détecteur (état : #{out[:state]})." if fallback.strip.empty?
            out[:reason] = fallback
          end

          raw_evidence = out.key?(:evidence) ? out[:evidence] : opts[:evidence]
          unless raw_evidence.nil? || array_of_strings?(raw_evidence)
            out[:evidence_detail] = raw_evidence
          end
          out[:evidence] = evidence_lines(raw_evidence).freeze

          out
        end

        # Délai dépassé : toujours « inconnu », jamais « non détecté ».
        def timeout_result(reason: nil, evidence: nil, **legacy)
          normalize_result(
            legacy.merge(
              state: :unknown, unknown: true, timed_out: true, detected: nil,
              severity: :unknown, confidence: 0,
              evidence: evidence.nil? ? ['timeout'] : evidence,
              reason: reason || 'Délai dépassé : le détecteur n’a pas terminé dans le temps imparti ; aucun résultat exploitable.'
            )
          )
        end

        # Exception interne : classe seule tracée, message non recopié
        # (peut contenir des données externes).
        def error_result(error, reason: nil, evidence: nil, **legacy)
          label = error.is_a?(Exception) ? error.class.name : error.to_s
          normalize_result(
            legacy.merge(
              state: :error, unknown: true, error: label, detected: nil,
              severity: :unknown, confidence: 0,
              evidence: evidence.nil? ? ["error: #{label}"] : evidence,
              reason: reason || "Erreur interne du détecteur (#{label}) : aucun résultat exploitable."
            )
          )
        end

        # Précondition absente (VPN inactif, hors ligne…) : rien n'a été évalué.
        def not_applicable_result(reason: nil, evidence: nil, **legacy)
          normalize_result(
            legacy.merge(
              state: :not_applicable,
              evidence: evidence.nil? ? [] : evidence,
              reason: reason || 'Contrôle non applicable dans le contexte courant.'
            )
          )
        end

        # Problèmes structurels du contrat (liste vide = conforme).
        def contract_problems(result)
          return ['résultat absent ou non-Hash'] unless result.is_a?(Hash)

          problems = []
          problems << 'state invalide' unless STATES.include?(result[:state])
          conf = result[:confidence]
          problems << 'confidence hors 0..100' unless conf.is_a?(Integer) && conf.between?(0, 100)
          evidence = result[:evidence]
          problems << 'evidence doit être un Array de String' unless array_of_strings?(evidence)
          problems << 'reason vide' if result[:reason].to_s.strip.empty?
          problems << 'clé detected absente' unless result.key?(:detected)
          problems << 'detected doit être true, false ou nil' unless [true, false, nil].include?(result[:detected])
          problems << 'severity invalide' unless SEVERITIES.include?(result[:severity])
          problems
        end

        # Incohérences sémantiques (non bloquantes) à traiter séparément.
        def contract_warnings(result)
          return [] unless result.is_a?(Hash)

          warnings = []
          if %i[unknown error].include?(result[:state]) && result[:detected] == false
            warnings << "state=#{result[:state].inspect} avec detected=false : un consommateur qui ne lit que `detected` prendrait ce cas pour une absence prouvée"
          end
          warnings
        end

        private

        def infer_detected(out)
          return nil if out[:unknown] == true || out[:error]
          return nil if %i[unknown error not_applicable].include?(out[:state])
          return out[:leak] if out[:leak] == true || out[:leak] == false

          nil
        end

        def coerce_severity(value)
          sym = value.is_a?(String) ? value.strip.downcase.to_sym : value
          SEVERITIES.include?(sym) ? sym : nil
        end

        def derive_state(out, sev)
          return :error if out[:error]
          return :unknown if out[:unknown] == true || out[:detected].nil?
          return :ok if out[:detected] == false

          sev == :low ? :warning : :detected
        end

        def derive_severity(out)
          case out[:state]
          when :not_applicable then :none
          when :unknown, :error then :unknown
          else
            if out[:detected] == false
              :none
            elsif out[:leak] == true
              :high
            else
              :unknown
            end
          end
        end

        def default_confidence(state)
          case state
          when :unknown, :error then 0
          when :not_applicable then 100
          else 50
          end
        end

        def array_of_strings?(value)
          value.is_a?(Array) && value.all? { |item| item.is_a?(String) }
        end

        def evidence_lines(raw)
          items = case raw
                  when nil then []
                  when Hash then raw.map { |key, value| "#{key}=#{value}" }
                  when Array then raw.flatten
                  else [raw]
                  end
          items.compact.map do |item|
            item.is_a?(Hash) ? item.map { |key, value| "#{key}=#{value}" }.join(' ') : item.to_s
          end
        end
      end

      private

      def build_result(state:, confidence:, evidence: [], reason: "", **legacy)
        self.class.normalize_result(
          legacy.merge(state: state, confidence: confidence, evidence: evidence, reason: reason)
        )
      end

      def unknown_result(reason:, evidence: [], confidence: 0, **legacy)
        build_result(state: :unknown, confidence: confidence, evidence: evidence, reason: reason, **legacy)
      end

      def error_result(error, **opts)
        self.class.error_result(error, **opts)
      end

      def timeout_result(**opts)
        self.class.timeout_result(**opts)
      end
    end

    class OpenPortsDetector < BaseDetector
      # API historique : renvoie un Array (consommé tel quel par le renderer).
      def detect
        @snapshot.netstat_snap.open_ports
      rescue StandardError => e
        Logger.warn("OpenPortsDetector failed: #{e.message}")
        []
      end

      # Meilleur effort : ajoute :process quand il est identifiable (sinon liste inchangée).
      # Runners injectables : réutilisation des sorties déjà collectées par
      # SystemSnapshot (lsof/netstat/ps relancés uniquement hors injection).
      def attribute_processes(ports, netstat_runner: nil, ps_runner: nil)
        Infrastructure::PortProcessResolver.enrich(ports, netstat_runner: netstat_runner, ps_runner: ps_runner)
      end

      # Contrat additif : liste vide ≠ « aucun port » si netstat n'a rien renvoyé.
      def detect_result
        netstat = @snapshot.netstat_snap
        ports = netstat.open_ports

        unless netstat.available?
          return unknown_result(
            confidence: 0, evidence: ['netstat: sortie indisponible'],
            reason: 'Sortie netstat vide ou indisponible : ports non vérifiables. Liste vide ≠ aucun port.',
            ports: []
          )
        end

        ignored = Infrastructure::NetstatSnapshot::IGNORE_PORTS.join(', ')
        if ports.empty?
          build_result(
            state: :ok, confidence: 70, evidence: [],
            reason: "Aucun port TCP en écoute hors ports standard ignorés (#{ignored}).",
            ports: ports, detected: false, severity: :none
          )
        else
          build_result(
            state: :detected, confidence: 70,
            evidence: ports.map { |entry| "tcp/#{entry[:port]} LISTEN" },
            reason: "#{ports.size} port(s) TCP en écoute hors ports standard ignorés (#{ignored}).",
            ports: ports, detected: true
          )
        end
      rescue StandardError => e
        Logger.warn("OpenPortsDetector#detect_result failed: #{e.message}")
        error_result(e, ports: [])
      end
    end

    # socketfilterfw : lecture seule, sans root. Filtrage ENTRANT par app ;
    # distinct de PF, ne dit rien du trafic sortant ni du Kill Switch.
    class AppFirewallDetector < BaseDetector
      BINARY = '/usr/libexec/ApplicationFirewall/socketfilterfw'

      # runner : lambda(flag) -> { success:, stdout:, stderr: } (injectable en test).
      def detect(runner: nil)
        if runner.nil?
          unless File.executable?(BINARY)
            return unknown_result(
              confidence: 0, evidence: ['socketfilterfw: introuvable'],
              reason: 'socketfilterfw introuvable : pare-feu applicatif illisible.',
              enabled: nil, detected: nil, unknown: true, severity: :unknown,
              message: '⚪ Non vérifiable'
            )
          end

          runner = lambda do |flag|
            Infrastructure::CommandExecutor.run(BINARY, flag, timeout: VPNChecker::Config::TIMEOUT_FAST)
          end
        end

        global = runner.call('--getglobalstate')
        unless global[:success]
          return unknown_result(
            confidence: 0, evidence: ['socketfilterfw --getglobalstate: échec'],
            reason: 'Lecture de l’état global impossible : non vérifiable.',
            enabled: nil, detected: nil, unknown: true, severity: :unknown,
            message: '⚪ Non vérifiable'
          )
        end

        text = global[:stdout].to_s
        state_match = text.match(/State\s*=\s*(\d)/)
        enabled = if state_match
                    state_match[1] != '0'
                  elsif text.match?(/\bdisabled\b/i)
                    false
                  elsif text.match?(/\benabled\b/i)
                    true
                  end
        if enabled.nil?
          return unknown_result(
            confidence: 0, evidence: ['socketfilterfw --getglobalstate: sortie non interprétable'],
            reason: 'Sortie du pare-feu applicatif ininterprétable : non vérifiable.',
            enabled: nil, detected: nil, unknown: true, severity: :unknown,
            message: '⚪ Non vérifiable'
          )
        end

        stealth = flag_from(runner.call('--getstealthmode'), /stealth mode is (on|off)/i, 'on')
        block_all = flag_from(runner.call('--getblockall'), /block all state set to (enabled|disabled)/i, 'enabled')

        evidence = [
          "mode furtif : #{describe(stealth, 'activé', 'désactivé')}",
          "blocage de toutes les connexions entrantes : #{describe(block_all, 'activé', 'désactivé')}"
        ]
        details = { enabled: enabled, stealth: stealth, block_all: block_all }

        if enabled
          build_result(
            state: :ok, confidence: 80, evidence: evidence,
            reason: 'Pare-feu applicatif activé : filtre les entrées par application (pas le trafic sortant).',
            detected: true, severity: :none, message: '🟢 Activé', **details
          )
        else
          build_result(
            state: :warning, confidence: 80, evidence: evidence,
            reason: 'Pare-feu applicatif désactivé : aucune application filtrée en entrée.',
            detected: false, severity: :unknown, message: '🔴 Désactivé', **details
          )
        end
      rescue StandardError => e
        Logger.warn("AppFirewallDetector: #{e.class}")
        error_result(e, enabled: nil, message: '⚪ Non vérifiable')
      end

      private

      def flag_from(result, pattern, true_word)
        return nil unless result.is_a?(Hash) && result[:success]

        match = result[:stdout].to_s.match(pattern)
        match ? match[1].downcase == true_word : nil
      end

      def describe(value, on_text, off_text)
        return 'non vérifiable' if value.nil?

        value ? on_text : off_text
      end
    end

    class EncryptedDNSDetector < BaseDetector
      DOQ_PORTS = [784, 853, 8853].freeze
      DOH_PROVIDERS = %w[cloudflared nextdns dnsproxy stubby].freeze

      def detect
        # Port en écoute = capacité, pas preuve d'usage ; seul un processus
        # reconnu reste un indice « présent ». Port seul rapporté à part,
        # sans effet sur état/score/icône.
        proc_methods = [detect_dnscrypt, detect_doh_process].compact
        port_methods = [detect_doh_port, detect_dot, detect_doq].compact.uniq
        methods = proc_methods.empty? ? port_methods : proc_methods

        if proc_methods.empty? && !port_methods.empty?
          return unknown_result(
            confidence: 15,
            evidence: port_methods.map { |name| "port en écoute: #{name} (capacité, pas un usage)" },
            reason: 'Un port DoH/DoT/DoQ en écoute ne prouve pas qu’un DNS chiffré est utilisé : aucun processus de résolveur chiffré reconnu, usage par le système non prouvé.',
            encrypted: nil, unknown: true, methods: methods, detected: nil, severity: :unknown,
            level: :port_only, port_only: true,
            message: "⚪ Port #{port_methods.join('/')} en écoute ; usage DNS chiffré non prouvé"
          )
        end

        if methods.empty?
          ps_available = !@snapshot.respond_to?(:ps_available) || @snapshot.ps_available
          if ps_available
            unknown_result(
              confidence: 0, evidence: [],
              reason: 'Aucun indice de chiffrement DNS ; un DoH/DoT navigateur, profil ou proxy n’est pas visible ici : absence de preuve ≠ absence de chiffrement.',
              encrypted: nil, unknown: true, methods: [], detected: nil, severity: :unknown,
              message: '⚪ Aucun chiffrement DNS détecté (DoH/DoT navigateur ou profil non visibles)'
            )
          else
            unknown_result(
              confidence: 0, evidence: ['ps: liste des processus indisponible'],
              reason: 'ps indisponible : relais DNS chiffré non vérifiable.',
              encrypted: nil, unknown: true, methods: [], detected: nil, severity: :unknown,
              process_list_unavailable: true,
              message: '⚪ Non vérifié (liste des processus indisponible)'
            )
          end
        else
          build_result(
            state: :detected, confidence: 40,
            evidence: methods.map { |method_name| "indice: #{method_name}" } +
                      port_methods.map { |name| "port en écoute: #{name} (capacité, pas un usage)" },
            reason: 'Indice local de chiffrement DNS (processus de résolveur chiffré observé) ; usage réel par le résolveur système non prouvé.',
            encrypted: true, methods: methods, detected: true, severity: :none,
            level: :present,
            message: "⚪ #{methods.join(' + ')} présent ; usage système non prouvé"
          )
        end
      end

      private

      def detect_dnscrypt
        procs = @snapshot.ps_procs
        procs_names = procs.is_a?(Hash) ? procs.values : procs
        return 'DNSCrypt' if procs_names&.any? { |p| p.include?('dnscrypt-proxy') }
        nil
      end

      # Processus reconnu seulement (indice « présent »).
      def detect_doh_process
        procs = @snapshot.ps_procs
        procs_names = procs.is_a?(Hash) ? procs.values : procs
        return 'DoH' if procs_names&.any? { |prov| DOH_PROVIDERS.any? { |p| prov.include?(p) } }
        nil
      end

      # Port seul (capacité) : jamais un indice d'usage.
      def detect_doh_port
        @snapshot.netstat_snap.doh? ? 'DoH' : nil
      end

      def detect_dot
        @snapshot.netstat_snap.dot? ? 'DoT' : nil
      end

      def detect_doq
        @snapshot.netstat_snap.doq? ? 'DoQ' : nil
      end
    end

    class VPNDetector < BaseDetector
      KNOWN_VPN_PROCESSES = Config::VPN_PROCESS_KEYWORDS

      def detect_tunnel_type(processes = nil)
        snapshot_procs = @snapshot.ps_procs
        procs = processes || (snapshot_procs.is_a?(Hash) ? snapshot_procs.values : snapshot_procs) || []
        ifaces = @snapshot.vpn_interfaces || []

        is_viscosity = procs.any? { |p| p.include?('viscosity') }
        utun_iface = ifaces.find { |i| i.start_with?('utun') }

        if is_viscosity && utun_iface
          "Viscosity (#{utun_iface})"
        elsif is_viscosity
          "Viscosity"
        elsif procs.any? { |p| p.include?('wireguard') || p.include?('wg') } || ifaces.any? { |i| i.start_with?('wg') }
          'WireGuard'
        elsif procs.any? { |p| p.include?('openvpn') } || ifaces.any? { |i| i.start_with?('tun') }
          'OpenVPN'
        elsif ifaces.any? { |i| i.start_with?('ppp') }
          'IPSec/L2TP'
        elsif ifaces.any? { |i| i.start_with?('zt') }
          'ZeroTier'
        elsif utun_iface
          "macOS UTUN (#{utun_iface})"
        else
          'Generic Tunnel'
        end
      end

      def detect
        interfaces = @snapshot.vpn_interfaces || []
        processes  = @snapshot.ps_procs || {}
        procs_names = processes.is_a?(Hash) ? processes.values : processes

        active_if = interfaces.any? { |iface| iface.start_with?('utun', 'tun', 'tap', 'wg', 'ppp') }
        active_pr = procs_names.any? { |proc_name| KNOWN_VPN_PROCESSES.include?(proc_name.downcase) }
        route_based_vpn = @snapshot.vpn_route_override?

        default_on_tunnel = route_based_vpn
        active_status = default_on_tunnel || active_if
        evidence = { tunnel_interface: active_if, default_route_tunnel: default_on_tunnel, vpn_process: active_pr }

        reason_text = if active_status
                        "VPN observé — route par défaut via tunnel : #{route_based_vpn ? 'oui' : 'non'} ; interface tunnel : #{active_if ? 'oui' : 'non'} ; processus VPN connu : #{active_pr ? 'oui' : 'non'}."
                      else
                        'Aucun tunnel VPN observé (interfaces, routes et processus analysés).'
                      end

        build_result(
          state: active_status ? :detected : :ok,
          confidence: calculate_confidence(active_if, active_pr, route_based_vpn),
          evidence: evidence,
          reason: reason_text,
          detected: active_status ? true : false,
          severity: :none,
          active: active_status,
          interface_based: active_if,
          process_based: active_pr,
          route_based: route_based_vpn,
          tunnel_type: active_status ? detect_tunnel_type(procs_names) : 'Inconnu',
          interface: interfaces.first,
          interfaces: interfaces
        )
      end

      private

      def calculate_confidence(has_interface, has_proc, has_route)
        return 0 unless has_route || (has_interface && has_proc)
        score = 0
        score += 40 if has_interface
        score += 35 if has_proc
        score += 25 if has_route
        [score, 100].min
      end
    end

    class KillSwitchDetector < BaseDetector
      # L'ancien code appelait detect(...), alors que l'implémentation exposait
      # uniquement evaluate. On garde les deux API pour éviter toute régression.
      def detect(vpn_active: nil)
        evaluate(vpn_active: vpn_active)
      rescue StandardError => e
        Logger.warn("KillSwitchDetector failed: #{e.message}")
        error_result(
          e,
          reason: 'Kill Switch non vérifiable : erreur interne du détecteur.',
          status: '⚪ Non vérifiable', broken: false, protection_proven: false
        )
      end

      def evaluate(vpn_active: nil)
        routes = snapshot.routing_table
        tunnel_active = vpn_active.nil? ? routes.vpn_tunnel_active? : !!vpn_active
        physical_gateway = routes.find_physical_default_gateway
        default_block_route = routes.has_default_block_route?

        if !tunnel_active
          build_result(
            state: :not_applicable, confidence: 100, evidence: routes.relevant_entries,
            reason: 'VPN inactif : Kill Switch non validable.',
            status: '⚪ Inactif', broken: false, protection_proven: false, tunnel_active: false
          )
        elsif default_block_route && physical_gateway.nil?
          unknown_result(
            confidence: 75, evidence: routes.relevant_entries,
            reason: 'Route bloquante par défaut présente ; la table seule ne prouve pas le blocage effectif après rupture du VPN.',
            status: '🟡 Configuration détectée, protection non prouvée',
            broken: false, protection_proven: false, tunnel_active: true
          )
        elsif physical_gateway
          unknown_result(
            confidence: 60,
            evidence: ["physical_gateway: #{physical_gateway}", 'vpn_active: true'],
            reason: 'Route du tunnel présente ; comportement après coupure non prouvable (netstat seul).',
            status: '🟡 Non vérifiable', broken: false, protection_proven: false, tunnel_active: true
          )
        else
          unknown_result(
            confidence: 50, evidence: routes.relevant_entries,
            reason: 'Tunnel détecté ; confinement après rupture non prouvé.',
            status: '🟡 Non vérifiable', broken: false, protection_proven: false, tunnel_active: true
          )
        end
      end
    end

    
    class DNSLeakDetector < BaseDetector
      def initialize(snapshot: nil, http_client: nil, dns_resolver: nil)
        @snapshot = snapshot
        @http_client = http_client
        @dns_resolver = dns_resolver
      end

      def detect(vpn_active: false)
        unless vpn_active
          return build_result(
            state: :not_applicable, confidence: 100, evidence: [],
            reason: 'VPN inactif : chemins DNS hors périmètre.',
            leak: false, detected: nil, unknown: false, severity: :none,
            message: '⚪ VPN inactif'
          )
        end

        unless @dns_resolver
          return unknown_result(
            reason: 'Résolveur indisponible : serveurs et chemins DNS inobservables.',
            leak: nil, detected: nil, unknown: true, severity: :unknown,
            message: '⚪ DNS non vérifiables : resolver manquant'
          )
        end

        dns_servers = @dns_resolver.dns_servers

        if dns_servers.empty?
          return unknown_result(
            reason: 'Aucun serveur DNS exploitable dans la configuration système : rien à analyser.',
            leak: nil, detected: nil, unknown: true, severity: :unknown,
            message: '⚪ DNS non vérifiables : aucun serveur DNS exploitable'
          )
        end

        results = @dns_resolver.prove_dns_paths(dns_servers)

        if results.empty?
          return unknown_result(
            reason: 'Aucune preuve de chemin DNS n’a pu être collectée.',
            leak: nil, detected: nil, unknown: true, severity: :unknown,
            message: '⚪ DNS non vérifiables : aucune preuve exploitable'
          )
        end

        unknown_results = results.select { |r| r[:status] == :unknown }
        non_tunnel_results = results.select do |r|
          r[:status] == :non_tunnel_path_observed
        end

      # Les relais locaux (loopback/LAN) : amont non observable (charte, BLOQUÉ).
      # Serveurs distants comptés séparément ; relais conservés en :evidence,
      # état :unknown (preuve insuffisante).
        local_relays = results.select { |r| r[:status] == :local_resolver_observed }
        remote_results = results.reject { |r| r[:status] == :local_resolver_observed }
        remote_total = remote_results.size
        remote_secure = remote_results.count { |r| r[:status] == :secure_path_observed }
        remote_note = if remote_total.zero?
                        'aucun serveur distant observé'
                      else
                        "#{remote_secure}/#{remote_total} serveur(s) distant(s) via le tunnel"
                      end

        if non_tunnel_results.any?
          incomplete = !unknown_results.empty?
          reason_text = 'Au moins un serveur DNS est joint par une interface hors tunnel (preuve par la table de routage).'
          reason_text += ' Certains autres serveurs restent non vérifiables.' if incomplete
          build_result(
            state: :detected, confidence: 85, evidence: results,
            reason: reason_text,
            leak: true, detected: true, unknown: incomplete, incomplete: incomplete, severity: :high,
            message: "🔴 Chemin DNS hors tunnel observé : " \
                     "#{non_tunnel_results.map { |r| "#{r[:ip]} via #{r[:interface]}" }.join(', ')}"
          )
        elsif local_relays.any?
          unknown_result(
            confidence: 30,
            evidence: results,
            reason: "#{remote_note} ; #{local_relays.size} relais local(aux) (loopback/LAN) configuré(s) : le résolveur amont n’est pas observé, donc le chemin réel de ses requêtes n’est pas prouvé.",
            leak: nil, detected: nil, unknown: true, severity: :unknown,
            message: "🟡 Relais DNS local actif ; #{remote_note}, amont non vérifié"
          )
        elsif unknown_results.any?
          unknown_result(
            confidence: 0, evidence: results,
            reason: "Le chemin d’au moins un serveur DNS n’a pas pu être observé : preuves insuffisantes (#{remote_note}).",
            leak: nil, detected: nil, unknown: true, severity: :unknown,
            message: "🟡 Chemin DNS non vérifiable : #{remote_note}"
          )
        else
          build_result(
            state: :ok, confidence: 85, evidence: results,
            reason: 'Tous les serveurs DNS observés sont joints par une interface tunnel.',
            leak: false, detected: false, unknown: false, severity: :none,
            message: '🟢 Tous les chemins DNS observés utilisent une interface tunnel'
          )
        end
      rescue StandardError => e
        Logger.warn("DNSLeakDetector: #{e.class} - #{e.message}")

        error_result(
          e,
          reason: 'Analyse DNS interrompue : résultat non vérifiable.',
          leak: nil,
          message: '⚪ Analyse DNS interrompue : résultat non vérifiable'
        )
      end
    end


    class LeakDetector < BaseDetector
      def stun_service_detected?
        @snapshot.netstat_snap.stun_service_detected?
      end

      def detect_ipv6_leak(snapshot_param = nil, public_ipv6 = nil)
        curr_snapshot = snapshot_param || @snapshot
        ipv6_interface_active = curr_snapshot.ipv6_interface_active?
        vpn_route_active      = curr_snapshot.vpn_route_override?

        if ipv6_interface_active && public_ipv6 && vpn_route_active
          tunnel_ipv6 = curr_snapshot.vpn_ipv6_interface?
          unknown_result(
            confidence: tunnel_ipv6 ? 40 : 30,
            evidence: [
              'ipv6_interface_active',
              'public_ipv6: présente',
              'vpn_route_override: présent',
              "vpn_ipv6_interface: #{tunnel_ipv6 ? 'présente' : 'absente'}",
              'effective_ipv6_path: non mesuré'
            ],
            reason: 'IPv6 publique observée ; interface et route ne prouvent pas le chemin effectif.',
            leak: nil, detected: nil, unknown: true, severity: :unknown,
            message: tunnel_ipv6 ? '⚪ IPv6 via VPN possible, chemin non vérifié' : '🟡 Risque IPv6 à vérifier',
            active: true
          )
        elsif ipv6_interface_active && public_ipv6.nil?
          Logger.warn("IPv6 global actif mais adresse IPv6 publique non vérifiable")
          unknown_result(
            confidence: 20,
            evidence: ['ipv6_interface_active', 'public_ipv6: non obtenue'],
            reason: 'IPv6 globale active, IP publique indéterminée : exposition non vérifiable.',
            leak: nil, detected: nil, unknown: true, severity: :unknown,
            message: '🟡 IPv6 actif mais non vérifiable', active: true
          )
        elsif ipv6_interface_active
          Logger.warn("IPv6 actif sans route VPN observée : chemin effectif non confirmé")
          unknown_result(
            confidence: 30,
            evidence: ['ipv6_interface_active', 'public_ipv6: présente', 'vpn_route_override: absent'],
            reason: 'IPv6 globale active sans route VPN : sortie hors tunnel possible, chemin non confirmé.',
            leak: nil, detected: nil, unknown: true, severity: :unknown,
            message: '🟡 Risque de fuite IPv6 à vérifier', active: true
          )
        else
          # Décision j : vert = fait local observable de l'instantané, ne prouve
          # rien après reconnexion ; réserve conservée.
          build_result(
            state: :ok, confidence: 70,
            evidence: ['ipv6_interface_active: false'],
            reason: 'Aucune interface IPv6 globale active observée.',
            leak: false, detected: false, severity: :none,
            message: '🟢 Aucune', active: false
          )
        end
      end
    end

    class WebRTCLeakDetector < BaseDetector
      # Ce script ne peut pas observer les candidats ICE/WebRTC du navigateur.
      def detect(vpn_ip: nil)
        unknown_result(
          confidence: 0, evidence: [],
          reason: 'Le script Ruby ne mesure pas les adresses ICE/WebRTC du navigateur.',
          leak: nil, detected: nil, unknown: true, severity: :unknown,
          message: '⚪ Non testé (test navigateur requis)'
        )
      end
    end

    class TorDetector < BaseDetector
      def detect(ip: nil)
        if ip.nil? || %w[Non\ détectée Inconnu].include?(ip)
          return unknown_result(
            confidence: 0, evidence: ['ip_publique: indisponible'],
            reason: 'IP publique indisponible : comparaison avec la liste Tor impossible.',
            active: false, detected: nil, unknown: true, severity: :unknown,
            message: '🟡 Inactif'
          )
        end

        socks_open = test_socks_proxy
        tor_process = tor_process_running?
        exit_nodes = exit_node_list
        exit_node = exit_nodes.include?(ip)
        exit_list_available = !exit_nodes.empty?
        active = socks_open || tor_process || exit_node
        message = active ? '🟣 Actif' : '⚪ Inactif'

        if active
          evidence = []
          evidence << 'socks5: 127.0.0.1:9050' if socks_open
          evidence << 'processus: tor/obfs4proxy' if tor_process
          evidence << 'ip_publique: nœud de sortie Tor connu' if exit_node
          build_result(
            state: :detected, confidence: exit_node ? 90 : 60, evidence: evidence,
            reason: exit_node ? 'L’IP publique figure dans la liste des nœuds de sortie Tor.' : 'Indice local de Tor (proxy SOCKS ou processus) ; il ne prouve pas que le trafic sortant passe par Tor.',
            active: true, detected: true, severity: :none, message: message
          )
        elsif exit_list_available
          build_result(
            state: :ok, confidence: 70,
            evidence: ['liste_noeuds_sortie: disponible', 'socks5: fermé', 'processus: absent'],
            reason: 'Ni proxy SOCKS local, ni processus Tor, ni IP de sortie Tor connue (liste potentiellement ancienne).',
            active: false, detected: false, severity: :none, message: message
          )
        else
          unknown_result(
            confidence: 20,
            evidence: ['liste_noeuds_sortie: indisponible', 'socks5: fermé', 'processus: absent'],
            reason: 'Aucun indice Tor local ; liste des nœuds de sortie indisponible : non vérifiable.',
            active: false, detected: nil, unknown: true, severity: :unknown, message: message
          )
        end
      end

      private

      def test_socks_proxy
        socket = Timeout.timeout(0.5) { TCPSocket.new("127.0.0.1", 9050) }
        socket.write("\x05\x01\x00")
        response = nil
        response = socket.readpartial(2) if IO.select([socket], nil, nil, 0.5)
        socket.close rescue nil
        response == "\x05\x00"
      rescue StandardError => e
        Logger.log_timeout("TorDetector SOCKS", "SOCKS5 Proxy Check") if e.is_a?(Timeout::Error)
        false
      end

      def tor_process_running?
        tor_procs = %w[tor obfs4proxy]
        procs = @snapshot.ps_procs
        procs_names = procs.is_a?(Hash) ? procs.values : procs
        ((procs_names || []) & tor_procs).any?
      end

      def exit_node_list
        fetch_tor_exits
      end

      def fetch_tor_exits
        cached = Infrastructure::SecureDiskCache.read_json(
          Config::TOR_EXIT_CACHE_FILE,
          ttl: Config::TOR_EXIT_CACHE_TTL
        )
        return cached.to_set if cached.is_a?(Array)

        res = @http_client.get(
          'https://check.torproject.org/exit-addresses',
          timeout: VPNChecker::Config::TIMEOUT_FAST
        )
        exits = res ? res.scan(/ExitAddress\s+([0-9\.]+)/).flatten.uniq : []
        Infrastructure::SecureDiskCache.write_json(Config::TOR_EXIT_CACHE_FILE, exits) unless exits.empty?
        exits.to_set
      end
    end

    class IPv6LeakDetector < BaseDetector
      def detect(public_ipv6 = nil)
        LeakDetector.new(snapshot: @snapshot, http_client: @http_client).detect_ipv6_leak(@snapshot, public_ipv6)
      end
    end
    
    class ProviderDetector < BaseDetector
      def detect(geo_info: {}, ip: nil)
        if ip.nil? || %w[Non\ détectée Inconnu].include?(ip)
          return unknown_result(
            confidence: 0, evidence: ['ip_publique: indisponible'],
            reason: 'IP publique indisponible : classification du fournisseur impossible.',
            provider: 'Inconnu', type: Enums::InfrastructureType[:UNKNOWN],
            unknown: true, detected: nil, severity: :unknown
          )
        end

        info = geo_info || {}
        org = info['org'] || info[:org] || ''
        asn_raw = info['asn'] || info[:asn] || ''
        asn_num = asn_raw.to_s.gsub(/\D/, '').to_i
        raw_type = info['type'] || info[:type]
        rdns = info[:reverse_dns].to_s.downcase
        org_down = org.to_s.downcase

        provider = detect_provider_from_mappings(org_down) || detect_provider_from_asn(asn_raw.to_s)

        infra_types = Enums::InfrastructureType
        declared_type = raw_type.to_s.strip.downcase.to_sym
        type = if RESIDENTIAL_ASNS.key?(asn_num)
                 infra_types[:RESIDENTIAL]
               elsif infra_types.value?(declared_type) && declared_type != :unknown
                 declared_type
               elsif !provider.nil? || rdns.include?('hosted') || rdns.include?('vpn') || org_down.include?('worldstream') || org_down.include?('datacenter')
                 infra_types[:HOSTING]
               else
                 infra_types[:UNKNOWN]
               end

        provider_name = provider || (RESIDENTIAL_ASNS[asn_num] if RESIDENTIAL_ASNS.key?(asn_num)) || (org.empty? ? 'INCONNU' : org.sub(/^AS\d+\s*/, ''))
        confidence = calculate_confidence(org_down, asn_raw.to_s, provider)

        matched = !provider.nil?
        build_result(
          state: matched ? :detected : :ok,
          confidence: confidence,
          evidence: [matched ? "motif fournisseur: #{provider}" : 'motif fournisseur: aucun', "type: #{type}"],
          reason: matched ? 'Fournisseur reconnu par motif sur l’organisation ou l’ASN (heuristique).' : 'Aucun fournisseur VPN/hébergeur connu reconnu (liste heuristique non exhaustive).',
          detected: matched, severity: :none,
          provider: provider_name, type: type
        )
      end

      private

      def detect_provider_from_mappings(org_down)
        return nil if org_down.empty?
        VPNChecker::Helpers.detect_vpn_provider(org_down)
      end

      def detect_provider_from_asn(asn)
        return nil if asn.empty?
        asn_upper = asn.upcase
        VPNChecker::Helpers.detect_vpn_provider(asn_upper)
      end

      def calculate_confidence(org_down, asn_str, provider)
        score = 0
        score += 40 if provider && provider != 'Inconnu'
        score += 30 if org_down.include?('vpn') || asn_str.downcase.include?('vpn')
        score += 20 if org_down.include?('datacenter') || org_down.include?('hosting')
        [score, 100].min
      end
    end

    class SplitTunnelDetector < BaseDetector
      def initialize(snapshot: nil, http_client: nil, dns_resolver: nil, reverse_dns: nil, bypass_source: nil)
        super(snapshot: snapshot, http_client: http_client, dns_resolver: dns_resolver)
        @reverse_dns = reverse_dns
        @bypass_source = bypass_source
      end

      def detect(vpn_active: false, target_domain: nil)
        unless vpn_active
          return build_result(
            state: :not_applicable, confidence: 100,
            evidence: [], reason: 'VPN inactif : Split Tunnel non évaluable.',
            leak: false, detected: false, severity: :none, message: '⚪ VPN Inactif'
          )
        end

        # target_domain seul ≠ route autorisée : décision sur IP déclarée
        # (VPN Bypass) ou IP statique de confiance, jamais sur le nom.

        unless @snapshot.respond_to?(:routes)
          return build_result(
            state: :unknown, confidence: 0, evidence: [],
            reason: 'Table de routage indisponible : aucune conclusion possible.',
            leak: nil, detected: nil, unknown: true, severity: :unknown,
            message: '🟡 Split Tunnel non vérifiable (table de routage indisponible)'
          )
        end

        routes = Array(@snapshot.routes).map { |line| line.to_s.strip }.reject(&:empty?)
        if routes.empty?
          return build_result(
            state: :unknown, confidence: 0, evidence: [],
            reason: 'Table vide ou collecte échouée : absence de preuve ≠ absence de fuite.',
            leak: nil, detected: nil, unknown: true, severity: :unknown,
            message: '🟡 Split Tunnel non vérifiable (aucune route exploitable)'
          )
        end

        classified = routes.map { |route_line| [route_line, classify_route(route_line)] }
        leaks = classified.select { |_, kind| kind == :internet_host_route_via_physical }

        if leaks.any?
          # Exceptions : IP statiques fiables et routes VPN Bypass déclarées ;
          # un PTR sur domaine connu ne suffit pas.
          trusted, declared, unverified = partition_trusted(leaks)

          if unverified.empty?
            parts = []
            parts << "#{trusted.size} destination(s) de confiance (liste blanche)" if trusted.any?
            parts << "#{declared.size} route(s) hôte publique(s) corrélée(s) à VPN Bypass" if declared.any?
            # v5.9.8 : décompte par destination UNIQUE ; routes annoncées sans
            # route hôte corrélée nommées.
            declared_unique = declared.map { |line| line.to_s.split.first.to_s }.uniq.size
            missing_announced = announced_unmatched(declared, routes)
            # RFC1918 annoncée + route hôte via interface physique : classée
            # :lan_private (hors décompte public) mais corrélée.
            lan_covered = missing_announced.select { |item| item[:where] == :private_lan }
            missing_announced -= lan_covered
            declared_unique += lan_covered.size
            parts << "#{lan_covered.size} route(s) LAN privée(s) annoncée(s) et présente(s)" if lan_covered.any?
            return build_result(
              state: :ok, confidence: declared.empty? ? 90 : 80,
              evidence: trusted.map { |line, label| "#{line}  # confiance: #{label}" } +
                        declared.map { |line| "#{line}  # déclaré: VPN Bypass" } +
                        lan_covered.map { |item| "#{item[:line]}  # déclaré: VPN Bypass (LAN privée)" },
              reason: "#{parts.join(' • ')} : exceptions intentionnelles du tunnel, pas des fuites.",
              leak: false, detected: false, severity: :none,
              trusted_count: trusted.size, declared_count: declared.size,
              declared_unique_count: declared_unique, missing_announced: missing_announced,
              lan_covered_count: lan_covered.size,
              message: "🟢 #{parts.join(' • ')}"
            )
          end

          leaks = unverified.map { |line| [line, :internet_host_route_via_physical] }
          notes = []
          notes << "#{trusted.size} route(s) rattachée(s) à la liste blanche" unless trusted.empty?
          notes << "#{declared.size} route(s) déclarée(s) par VPN Bypass" unless declared.empty?
          trusted_note = notes.empty? ? '' : " ; #{notes.join(' • ')}"
          # Route hôte publique sur interface physique : peut être une route de
          # service (VPN, DNS…) ; la table seule ne prouve pas une fuite.
          # Drapeau PROTO1 : indice de créateur commun, pas une preuve d'origine.
          proto1_count = leaks.count { |line, _| line.split[2].to_s.include?('1') }
          scope_label = if proto1_count == leaks.size
                          "#{leaks.size} route(s) hôte marquée(s) PROTO1 via interface physique"
                        elsif proto1_count.positive?
                          "#{leaks.size} route(s) hôte via interface physique, dont #{proto1_count} marquée(s) PROTO1"
                        else
                          "#{leaks.size} route(s) hôte via interface physique"
                        end
          build_result(
            state: :unknown, confidence: 45,
            evidence: leaks.map(&:first),
            reason: 'Des routes hôte publiques via interface physique : exceptions VPN possibles. Fuite à confirmer par corrélation avec les endpoints du tunnel et les routes effectives.' + trusted_note,
            leak: nil, detected: true, severity: :medium,
            proto1_count: proto1_count,
            message: "🟡 Split Tunnel à vérifier (#{scope_label} ; fuite non confirmée#{trusted_note})"
          )
        else
          usable = classified.select { |_, kind| kind != :unknown }
          if usable.empty?
            build_result(
              state: :unknown, confidence: 0, evidence: routes,
              reason: 'Lignes non interprétables : routage non évaluable.',
              leak: nil, detected: nil, unknown: true, severity: :unknown,
              message: '🟡 Split Tunnel non vérifiable (routes non interprétables)'
            )
          else
            build_result(
              state: :unknown, confidence: 55,
              evidence: usable.map(&:first),
              reason: 'Aucune route hôte explicite via interface physique ; ne prouve pas que tout le trafic Internet passe par le VPN.',
              # detected: nil : état inconnu, pas une absence prouvée.
              leak: nil, detected: nil, unknown: true, severity: :low,
              message: '🟡 Aucun indice explicite détecté ; routage complet non prouvé'
            )
          end
        end
      end

      private

      # Sépare les routes hôte « leak » : IP fiables, exceptions VPN Bypass,
      # destinations non vérifiées. Un PTR n'est jamais une preuve.
      def partition_trusted(leaks)
        trusted = []
        declared = []
        unverified = []
        addresses = bypass_source.declared_addresses
        leaks.each do |line, _kind|
          destination = line.to_s.split.first.to_s
          if VPNChecker.whitelisted_ip?(destination)
            trusted << [line, "IP #{destination}"]
            next
          end
          if bypass_source.declared?(addresses, destination)
            declared << line
            next
          end
          # PTR non fiable (nom arbitraire possible) : renseignement seul,
          # jamais une exception « sûre ».
          unverified << line
        end
        [trusted, declared, unverified]
      end

      # v5.9.8 : routes VPN Bypass sans route hôte corrélée ; :absent,
      # :other_route ou :ipv6. Meilleur effort, sans effet sur le verdict.
      def announced_unmatched(declared_lines, all_routes)
        announced = Array(bypass_source.declared_addresses)
        matched = declared_lines.map { |line| parse_route_destination(line) }.compact
        announced.each_with_object([]) do |addr, missing|
          next unless addr.respond_to?(:include?)
          next if matched.any? { |dest| addr.include?(dest) }

          label = format_announced(addr)
          if addr.respond_to?(:ipv6?) && addr.ipv6?
            missing << { address: label, where: :ipv6 }
            next
          end
          other = all_routes.find do |line|
            dest = parse_route_destination(line)
            dest && addr.include?(dest)
          end
          if other
            parts = other.to_s.split
            dest = parse_route_destination(other)
            lan_host_physical = dest && private_or_local_destination?(dest.to_s) &&
                                parts[3].to_s.match?(/\Aen\d+\z/i) && parts[2].to_s.include?('H')
            missing << { address: label, where: (lan_host_physical ? :private_lan : :other_route),
                         flags: parts[2].to_s, via: parts[3].to_s, line: other.to_s }
          else
            missing << { address: label, where: :absent }
          end
        end
      rescue StandardError => e
        Logger.warn("SplitTunnelDetector announced_unmatched: #{e.class}: #{e.message}")
        []
      end

      def parse_route_destination(line)
        text = line.to_s.split.first.to_s.split('/').first.to_s
        return nil if text.empty?
        IPAddr.new(text)
      rescue IPAddr::InvalidAddressError, ArgumentError
        nil
      end

      def format_announced(addr)
        full = addr.ipv6? ? 128 : 32
        prefix = addr.respond_to?(:prefix) ? addr.prefix : full
        prefix == full ? addr.to_s : "#{addr}/#{prefix}"
      end

      def reverse_dns
        @reverse_dns ||= Intelligence::ReverseDNS.new
      end

      def bypass_source
        @bypass_source || Infrastructure::VPNBypassSource
      end

      def classify_route(route_line)
        parts = route_line.to_s.strip.split
        return :unknown if parts.empty?

        destination = parts[0].to_s
        flags       = parts[2].to_s
        netif       = parts[3].to_s

        # Interface loopback
        return :lan_private if netif.match?(/\Alo\d*\z/i)

        # Classification des destinations IP
        begin
          address_text = destination.split('/').first
          # Retrait du scope d'interface (fe80::1%en1) avant classement
          # (IPAddr Ruby 2.6 n'interprète pas %en1).
          address_text = address_text.split('%', 2).first
          address = IPAddr.new(address_text)

          # Multicast IPv4 : 224.0.0.0/4
          if address.ipv4?
            multicast = IPAddr.new('224.0.0.0/4')
            return :multicast_link_local if multicast.include?(address)
          else
            # Multicast IPv6 : ff00::/8
            multicast = IPAddr.new('ff00::/8')
            return :multicast_link_local if multicast.include?(address)
          end

          # Link-local, loopback et plages privées
          return :multicast_link_local if address.link_local?
          return :lan_private if address.loopback? || address.private?
        rescue IPAddr::InvalidAddressError, ArgumentError
          # "default" et certaines destinations système ne sont pas des IP.
        end

        # Interfaces VPN
        if netif.match?(/\A(?:utun|tun|wg|ppp|tap)\d*\z/i)
          return :vpn_infrastructure
        end

        # Route système Apple spécifique
        return :apple_system if destination.start_with?('17.')

        # Route hôte via interface physique : à examiner, pas une preuve de fuite.
        physical_interface = netif.match?(/\Aen\d+\z/i)
        host_route = flags.include?('H') || flags.include?('UGHS')

        if physical_interface && host_route
          return :internet_host_route_via_physical
        end

        :unknown
      end

      def private_or_local_destination?(destination)
        ip = IPAddr.new(destination.sub(%r{/\d+\z}, '')) rescue nil
        return false unless ip
        ip.loopback? || ip.link_local? || ip.private? ||
          (ip.ipv4? && destination.start_with?('169.254.'))
      end
    end
  end

  module Intelligence
    class IPLookupService
      def initialize(http_client: nil)
        @http_client = http_client || Network::HTTPClient.new
      end

      # ipv6_lookup: false : pas d'interrogation externe pour une IPv6 publique
      # sans interface IPv6 globale active.
      def fetch_public_ips(ipv6_lookup: true)
        ipv4, ipv6 = nil, nil
        threads = []

        threads << Thread.new { ipv4 = fetch_fastest(VPNChecker::Config::PUBLIC_IP_APIS, :v4) }
        if ipv6_lookup
          threads << Thread.new { ipv6 = fetch_fastest(VPNChecker::Config::PUBLIC_IPV6_APIS, :v6) }
        end

        # fetch_fastest borne déjà chaque famille à TIMEOUT_FAST.
        # Un join(TIMEOUT_FAST) ici pouvait revenir avant l'affectation
        # de ipv4/ipv6 et perdre une IP déjà obtenue.
        threads.each(&:join)
        ipv6 = nil if ipv6 == ipv4

        {
          # Jamais de repli sur l'IP mémorisée : une valeur périmée serait présentée comme actuelle.
          v4: VPNChecker::Helpers.clean_str(ipv4, nil),
          v6: VPNChecker::Helpers.clean_str(ipv6, nil)
        }
      end

      private

      def fetch_fastest(api_configs, type)
        sorted_apis = api_configs.sort_by { |api| api[:priority] }
        mutex = Mutex.new
        result = nil

        # Concurrence décalée : l'API de priorité 1 part seule (comportement
        # séquentiel historique, moins de contention TLS sur le tunnel), les
        # suivantes 150 ms après. Plafond global inchangé (TIMEOUT_FAST).
        threads = sorted_apis.each_with_index.map do |api, index|
          Thread.new do
            sleep(0.15 * index)
            begin
              res = @http_client.get(api[:url], timeout: VPNChecker::Config::TIMEOUT_FAST)&.strip
              clean = sanitize_ip(res, type)
              mutex.synchronize { result ||= clean } if clean
            rescue StandardError
              # Ignoré : les autres threads tentent leur chance.
            end
          end
        end

        # Plafond GLOBAL = TIMEOUT_FAST (pas N × join). Les threads encore
        # vivants sont arrêtés : sinon leurs poignées TLS restent ouvertes
        # pendant le reste du rafraîchissement.
        join_bounded(threads, VPNChecker::Config::TIMEOUT_FAST)
        result
      end

      def join_bounded(threads, seconds)
        deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + seconds.to_f
        threads.each do |thread|
          remaining = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
          break if remaining <= 0
          thread.join(remaining)
        end
      ensure
        threads.each do |thread|
          next unless thread&.alive?
          thread.kill
          thread.join(0.05)
        end
      end

      def sanitize_ip(ip, type)
        return nil if ip.nil? || ip.empty?
        clean_ip = ip.strip
        return nil unless VPNChecker.valid_ip?(clean_ip)

        parsed = IPAddr.new(clean_ip)
        if type == :v4 && parsed.ipv4?
          clean_ip
        elsif type == :v6 && parsed.ipv6?
          clean_ip
        end
      rescue ArgumentError, IPAddr::InvalidAddressError
        nil
      end
    end

    class GeoLookupService
      def initialize(reverse_dns = nil, http_client: nil)
        @reverse_dns = reverse_dns
        @http_client = http_client || Network::HTTPClient.new
      end

      def fetch_geo_and_ptr(ip_address)
        geo_res = geo(ip_address)
        ptr_res = @reverse_dns ? @reverse_dns.lookup(ip_address) : nil

        {
          geo: geo_res || fallback_geo,
          ptr: ptr_res
        }
      end

      def geo(ip)
        return fallback_geo if ip == 'Non détectée' || ip.nil? || !VPNChecker.valid_ip?(ip)

        res = fetch_ipwhois(ip)
        return res if res && !res.empty?

        res = fetch_ipapi(ip)
        return res if res && !res.empty?

        fallback_geo
      end

      def fallback_geo
        {
          country: nil, country_code: nil, region: nil, city: nil,
          latitude: nil, longitude: nil, timezone: nil,
          asn: nil, org: nil, type: Enums::InfrastructureType[:UNKNOWN]
        }
      end

      private

      def fetch_ipwhois(ip)
        res = @http_client.get("https://ipwho.is/#{ip}", timeout: VPNChecker::Config::TIMEOUT_SLOW)
        return {} unless res

        json = @http_client.parse_json_safely(res)
        return {} unless json['success']

        {
          country: VPNChecker::Helpers.clean_str(json['country'], nil),
          country_code: VPNChecker::Helpers.clean_str(json['country_code'], nil),
          region: VPNChecker::Helpers.clean_str(json['region'], nil),
          city: VPNChecker::Helpers.clean_str(json['city'], nil),
          latitude: (json['latitude'] rescue nil),
          longitude: (json['longitude'] rescue nil),
          timezone: VPNChecker::Helpers.clean_str(json.dig('timezone', 'id'), nil),
          asn: VPNChecker::Helpers.clean_str(json.dig('connection', 'asn') ? "AS#{json.dig('connection', 'asn')}" : nil, nil),
          org: VPNChecker::Helpers.clean_str(json.dig('connection', 'org') || json.dig('connection', 'isp'), nil),
          type: VPNChecker::Helpers.clean_str(json.dig('connection', 'type'), Enums::InfrastructureType[:UNKNOWN])
        }
      rescue StandardError
        {}
      end

      def fetch_ipapi(ip)
        res = @http_client.get("https://ipapi.co/#{ip}/json/", timeout: VPNChecker::Config::TIMEOUT_SLOW)
        return {} unless res

        json = @http_client.parse_json_safely(res)
        return {} unless json['country_name']

        {
          country: VPNChecker::Helpers.clean_str(json['country_name'], 'Inconnu'),
          country_code: VPNChecker::Helpers.clean_str(json['country_code'], 'XX'),
          region: VPNChecker::Helpers.clean_str(json['region'], 'Inconnu'),
          city: VPNChecker::Helpers.clean_str(json['city'], 'Inconnu'),
          latitude: (json['latitude'] rescue nil),
          longitude: (json['longitude'] rescue nil),
          timezone: VPNChecker::Helpers.clean_str(json['timezone'], nil),
          asn: VPNChecker::Helpers.clean_str(json['asn'], nil),
          org: VPNChecker::Helpers.clean_str(json['org'], nil),
          type: Enums::InfrastructureType[:UNKNOWN]
        }
      rescue StandardError
        {}
      end
    end

    class ReverseDNS
      def initialize(http_client: nil)
        @http_client = http_client || Network::HTTPClient.new
      end

      def lookup(ip)
        return nil if ip == 'Non détectée' || ip.nil? || ip.to_s.empty? || !VPNChecker.valid_ip?(ip)

        resolver = Resolv::DNS.new
        resolver.timeouts = VPNChecker::Config::TIMEOUT_DNS

        Timeout.timeout(VPNChecker::Config::TIMEOUT_FAST) do
          resolver.getname(ip).to_s
        end
      rescue Timeout::Error => e
        Logger.log_timeout("ReverseDNS", "Lookup IP #{ip}")
        nil
      rescue StandardError
        nil
      end
    end

    class SecurityScore
      # v5.9.8 : plafond d'affichage (calcul inchangé) ; score affiché plafonné
      # à CONFIDENCE_CAP si moins de la moitié des contrôles vérifiés.
      CONFIDENCE_CAP = 70

      def self.confidence_capped?(coverage)
        coverage.is_a?(Array) && coverage.size == 2 &&
          coverage[0].is_a?(Integer) && coverage[1].is_a?(Integer) &&
          coverage[1].positive? && coverage[0] * 2 < coverage[1]
      end

      def self.display_score(score, coverage)
        return score unless score.is_a?(Numeric)
        confidence_capped?(coverage) ? [score, CONFIDENCE_CAP].min : score
      end

      # Noms des contrôles sans preuve (statut nil) ; nil si non applicable.
      def self.unverified_check_names(ctx_struct)
        return nil unless ctx_struct[:ip_ok]
        vpn = ctx_struct[:vpn] || {}
        return nil unless vpn[:active]

        build_checks(ctx_struct).select { |check| check[:status].nil? }.map { |check| check[:name] }
      end

      def self.calculate(ctx_struct)
        return nil unless ctx_struct[:ip_ok]
        vpn = ctx_struct[:vpn] || {}
        return 25 unless vpn[:active]

        checks = build_checks(ctx_struct)

        applicable = checks.reject { |check| check[:status].nil? }
        return 50 if applicable.empty?

        total = applicable.sum { |check| check[:weight] }
        passed = applicable.sum { |check| check[:status] ? check[:weight] : 0 }
        # Le score ne doit pas transformer un état inconnu en échec certain.
        ((passed.to_f / total) * 90).round.clamp(0, 90)
      end

      # [vérifiés, total] ; nil si non applicable. Contrôle inconnu : ni réussi ni échoué.
      def self.coverage(ctx_struct)
        return nil unless ctx_struct[:ip_ok]
        vpn = ctx_struct[:vpn] || {}
        return nil unless vpn[:active]

        checks = build_checks(ctx_struct)
        [checks.count { |check| !check[:status].nil? }, checks.size]
      end

      def self.build_checks(ctx_struct)
        vpn = ctx_struct[:vpn] || {}
        [
          # Route-based (default route via tunnel) : indicateur fort (poids 25)
          { name: 'Route VPN', status: vpn[:route_based], weight: 25 },

          # DNS Leak : aucune requête DNS hors tunnel (poids 20)
          { name: 'Fuite DNS', status: tri_state(ctx_struct.dig(:dns_leak, :leak), false), weight: 20 },

          # IPv6 Leak : trafic IPv6 hors tunnel (poids 15)
          { name: 'Fuite IPv6', status: tri_state(ctx_struct.dig(:ipv6, :leak), false), weight: 15 },

          # Kill Switch : protection après chute du tunnel (poids 15)
          { name: 'Kill Switch', status: ks_ok?(ctx_struct[:ks]), weight: 15 },

          # Split Tunnel : routes non autorisées hors tunnel (poids 15)
          { name: 'Split Tunnel', status: split_ok?(ctx_struct[:split_tunnel]), weight: 15 },

          # Encrypted DNS : processus/port = indice ; seul le contrôle validé compte.
          { name: 'DNS chiffré', status: tri_state(ctx_struct.dig(:dns_encrypted, :verified), true), weight: 10 }
        ]
      end
      private_class_method :build_checks

      def self.tri_state(value, safe_value)
        return nil if value.nil?
        value == safe_value
      end
      private_class_method :tri_state

      def self.ks_ok?(ks)
        return nil unless ks.is_a?(Hash) && !ks.empty?

        # Les états non applicables/inconnus ne prouvent ni protection ni échec.
        return nil if %i[unknown error not_applicable].include?(ks[:state])
        return true if ks[:state] == :protected
        return false if ks[:state] == :exposed || ks[:broken] == true

        # Compatibilité stricte avec les anciens résultats structurés.
        return true if ks[:protection_proven] == true
        nil
      end
      private_class_method :ks_ok?

      def self.split_ok?(split)
        return nil if split.nil? || split.empty?
        # Un état inconnu, en erreur ou non applicable n'est ni une réussite ni un échec.
        return nil if %i[unknown error not_applicable].include?(split[:state])
        detected = split.key?(:detected) ? split[:detected] : split[:leak]
        return nil if detected.nil?
        !detected
      end
      private_class_method :split_ok?
    end

    class PerformanceMonitor
      def self.measure(internet_available: nil)
        internet_available = Infrastructure::NetTools.internet? if internet_available.nil?
        return { latency: nil, jitter: nil } unless internet_available

        cached = Infrastructure::SecureDiskCache.read_json(
          VPNChecker::Config::PERFORMANCE_CACHE_FILE,
          ttl: VPNChecker::Config::PERFORMANCE_CACHE_TTL
        )
        return cached if cached.is_a?(Hash) && cached.key?('latency') && cached.key?('jitter')

        latencies = measure_latencies
        return { latency: nil, jitter: nil } if latencies.empty?

        avg_lat = (latencies.sum / latencies.size).round
        jitter = latencies.size > 1 ? (latencies.max - latencies.min).round : 0
        result = { latency: "#{avg_lat} ms", jitter: "#{jitter} ms" }
        Infrastructure::SecureDiskCache.write_json(VPNChecker::Config::PERFORMANCE_CACHE_FILE, result)
        result
      end

      def self.measure_latencies
        latencies = []
        # Chaque hôte est sondé ; le premier répondant fournit la mesure.
        VPNChecker::Config::PING_HOSTS.each do |target_host|
          2.times do
            t1 = Time.now
            socket = nil
            begin
              socket = Timeout.timeout(0.5) { TCPSocket.new(target_host, 53) }
              latencies << ((Time.now - t1) * 1000).round
            rescue Timeout::Error => e
              Logger.log_timeout("PerformanceMonitor", "TCP Socket Ping #{target_host}")
            rescue StandardError
              nil
            ensure
              socket&.close rescue nil
            end
          end
          break unless latencies.empty?
        end
        latencies.compact
      end
    end
  end

  module Renderers
    module EmojiHelper
      module_function

      def country_code_to_emoji(code)
        return '🏳️' unless code.is_a?(String) && code.match?(/\A[A-Za-z]{2}\z/) && code.upcase != 'XX'

        code.upcase.codepoints.map { |c| (127397 + c).chr('UTF-8') }.join
      rescue StandardError
        '🏳️'
      end
    end

    class ContextBuilder
      def generate_live_context(snapshot, geo_data)
        fingerprint_raw = build_raw_fingerprint(snapshot)

        {
          fingerprint: generate_fingerprint_hash(fingerprint_raw),
          network_state: evaluate_network_protection(snapshot),
          geo_location: geo_data
        }
      end

      private

      def build_raw_fingerprint(snapshot)
        "#{snapshot.primary_interface}-#{snapshot.default_gateway}"
      end

      def generate_fingerprint_hash(fingerprint_raw)
        Digest::SHA256.hexdigest(fingerprint_raw)[0..11]
      end

      def evaluate_network_protection(snapshot)
        snapshot.vpn_active? ? Enums::ProtectionState[:PROTECTED] : Enums::ProtectionState[:EXPOSED]
      end
    end

    # MiniToml (v6.1.1) : sous-ensemble strict de TOML ; tout non compris ->
    # ParseError, aucune valeur devinée. Non supporté volontairement :
    # multilignes, dates, hex/octal, inf/nan.
    module MiniToml
      class ParseError < StandardError
        attr_reader :line

        def initialize(message, line)
          super("#{message} (ligne #{line})")
          @line = line
        end
      end

      class Parser
        BARE_KEY = /[A-Za-z0-9_-]+/.freeze
        NUMBER = /[+-]?\d[\d_]*(?:\.\d[\d_]*)?(?:[eE][+-]?\d+)?(?![\w:.-])/.freeze

        def initialize(text)
          source = text.to_s.dup.force_encoding(Encoding::UTF_8).scrub('')
          @source = source.sub(/\A\uFEFF/, '').gsub("\r\n", "\n")
          @s = StringScanner.new(@source)
          @defined_tables = Set.new
        end

        def parse
          root = {}
          current = root
          loop do
            skip_blank
            break if @s.eos?

            if @s.scan(/\[\[/)
              path = parse_key_path
              expect(']]')
              current = open_array_table(root, path)
            elsif @s.scan(/\[/)
              path = parse_key_path
              expect(']')
              current = open_table(root, path)
            else
              path = parse_key_path
              expect('=')
              skip_inline_space
              assign(current, path, parse_value)
            end
            end_of_line
          end
          root
        end

        private

        def bail!(message)
          consumed = @source.byteslice(0, @s.pos).to_s
          raise ParseError.new(message, consumed.count("\n") + 1)
        end

        def skip_blank
          @s.skip(/(?:[ \t\n]+|#[^\n]*)+/)
        end

        def skip_inline_space
          @s.skip(/[ \t]+/)
        end

        def expect(token)
          skip_inline_space
          bail!("'#{token}' attendu") unless @s.scan(/#{Regexp.escape(token)}/)
        end

        def end_of_line
          skip_inline_space
          @s.skip(/#[^\n]*/)
          return if @s.eos? || @s.scan(/\n/)

          bail!('fin de ligne attendue')
        end

        def parse_key_path
          parts = []
          loop do
            skip_inline_space
            parts << parse_key_part
            skip_inline_space
            break unless @s.scan(/\./)
          end
          parts
        end

        def parse_key_part
          if @s.check(/"/)
            parse_basic_string
          elsif @s.check(/'/)
            parse_literal_string
          else
            key = @s.scan(BARE_KEY)
            bail!('clé attendue') unless key
            key
          end
        end

        def parse_value
          case @s.peek(1)
          when '"' then parse_basic_string
          when "'" then parse_literal_string
          when '[' then parse_array
          when '{' then parse_inline_table
          else parse_scalar
          end
        end

        def parse_basic_string
          bail!('chaîne multiligne non supportée') if @s.check(/"""/)
          @s.getch
          out = +''
          loop do
            char = @s.getch
            bail!('chaîne non fermée') if char.nil? || char == "\n"
            return out if char == '"'

            if char == '\\'
              out << parse_escape
            else
              out << char
            end
          end
        end

        def parse_escape
          code = @s.getch
          case code
          when 'n' then "\n"
          when 't' then "\t"
          when 'r' then "\r"
          when 'b' then "\b"
          when 'f' then "\f"
          when '"' then '"'
          when '\\' then '\\'
          when 'u'
            hex = @s.scan(/[0-9a-fA-F]{4}/)
            bail!('séquence \\u invalide') unless hex
            [hex.hex].pack('U')
          when 'U'
            hex = @s.scan(/[0-9a-fA-F]{8}/)
            bail!('séquence \\U invalide') unless hex
            [hex.hex].pack('U')
          else
            bail!("séquence d'échappement invalide")
          end
        end

        def parse_literal_string
          bail!('chaîne multiligne non supportée') if @s.check(/'''/)
          literal = @s.scan(/'[^'\n]*'/)
          bail!('chaîne littérale non fermée') unless literal
          literal[1..-2]
        end

        def parse_scalar
          return true if @s.scan(/true(?![\w-])/)
          return false if @s.scan(/false(?![\w-])/)

          number = @s.scan(NUMBER)
          bail!('valeur non supportée') unless number
          clean = number.delete('_')
          clean.match?(/[.eE]/) ? clean.to_f : clean.to_i
        end

        def parse_array
          @s.getch
          items = []
          loop do
            skip_blank
            bail!('tableau non fermé') if @s.eos?
            return items if @s.scan(/\]/)

            items << parse_value
            skip_blank
            next if @s.scan(/,/)
            return items if @s.scan(/\]/)

            bail!("',' ou ']' attendu dans le tableau")
          end
        end

        def parse_inline_table
          @s.getch
          table = {}
          loop do
            skip_blank
            bail!('table inline non fermée') if @s.eos?
            return table if @s.scan(/\}/)

            path = parse_key_path
            expect('=')
            skip_blank
            assign(table, path, parse_value)
            skip_blank
            next if @s.scan(/,/)
            return table if @s.scan(/\}/)

            bail!("',' ou '}' attendu dans la table inline")
          end
        end

        def assign(table, path, value)
          node = table
          path[0...-1].each do |part|
            node[part] = {} unless node.key?(part)
            bail!("'#{part}' n'est pas une table") unless node[part].is_a?(Hash)
            node = node[part]
          end
          key = path.last
          bail!("clé dupliquée : #{path.join('.')}") if node.key?(key)
          node[key] = value
        end

        def walk(root, path)
          node = root
          path.each do |part|
            child = node[part]
            if child.nil?
              child = {}
              node[part] = child
            elsif child.is_a?(Array)
              child = child.last
              bail!("'#{part}' n'est pas une table") unless child.is_a?(Hash)
            elsif !child.is_a?(Hash)
              bail!("'#{part}' n'est pas une table")
            end
            node = child
          end
          node
        end

        def open_table(root, path)
          bail!("table dupliquée : [#{path.join('.')}]") if @defined_tables.include?(path)
          @defined_tables << path
          walk(root, path)
        end

        def open_array_table(root, path)
          parent = walk(root, path[0...-1])
          key = path.last
          list = parent[key]
          if list.nil?
            list = []
            parent[key] = list
          end
          bail!("'#{key}' n'est pas un tableau de tables") unless list.is_a?(Array)
          @defined_tables.delete_if { |known| known.length > path.length && known[0, path.length] == path }
          table = {}
          list << table
          table
        end
      end

      def self.parse(text)
        Parser.new(text).parse
      end
    end

    # Audit du fichier de blocage (v6.1.1) : en flux, sans stocker ni afficher
    # les entrées (numéros de ligne et raisons seuls). Grammaire APPROCHÉE :
    # ne prouve pas que dnscrypt-proxy charge chaque règle.
    module DNSCryptBlocklist
      MAX_BYTES = 64 * 1024 * 1024
      MAX_LINES = 2_000_000
      MAX_INVALID_SAMPLES = 5
      LABEL = /\A[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?\z/i.freeze
      PATTERN_CHARS = /\A[a-z0-9_.\-*?\[\]^!]+\z/i.freeze
      HOSTS_LINE = /\A\d{1,3}(?:\.\d{1,3}){3}\s+\S/.freeze
      SOURCE_MARKER = /\A\s*#+\s*Blocklist from\s+(.+?)\s*#+\s*\z/i.freeze

      module_function

      # Marqueurs de provenance déclarée, pas de fraîcheur ni de téléchargement prouvé.
      def source_marker(raw)
        match = raw.to_s.chomp.match(SOURCE_MARKER)
        match && match[1].to_s.strip
      end

      def source_age_days(mtime, now = Time.now)
        modified = mtime.is_a?(Time) ? mtime : Time.parse(mtime.to_s)
        delta = now - modified
        delta.negative? ? nil : (delta / 86_400).floor
      rescue StandardError
        nil
      end


      # Retourne [statut, détail, clé] :
      #   [:blank, nil, nil] | [:comment, nil, nil]
      #   [:valid, :domain|:exact|:pattern, clé_normalisée]
      #   [:invalid, raison, nil]
      def classify(raw)
        line = raw.strip
        return [:blank, nil, nil] if line.empty?
        return [:comment, nil, nil] if line.start_with?('#')
        return [:invalid, :hosts_format, nil] if line.match?(HOSTS_LINE)

        line = line.sub(/\s+#.*\z/, '')
        parts = line.split('@', -1)
        return [:invalid, :syntax, nil] if parts.length > 2

        name = parts[0].to_s.strip
        schedule = parts[1] && parts[1].strip
        return [:invalid, :syntax, nil] if name.empty? || (schedule && schedule.empty?)

        exact = name.start_with?('=')
        body = exact ? name[1..-1].to_s : name
        return [:invalid, :bad_label, nil] if body.empty? || body.length > 253

        if exact || !body.match?(/[*?\[]/)
          body.chomp('.').split('.', -1).each do |label|
            return [:invalid, :bad_label, nil] unless label.length <= 63 && label.match?(LABEL)
          end
          genre = exact ? :exact : :domain
        else
          return [:invalid, :bad_charset, nil] unless body.match?(PATTERN_CHARS)

          genre = :pattern
        end

        key = "#{exact ? '=' : ''}#{body.downcase}"
        key = "#{key}@#{schedule.downcase}" if schedule
        [:valid, genre, key]
      end

      def audit(path, max_bytes: MAX_BYTES)
        return { status: :not_configured } if path.nil? || path.to_s.empty?
        return { status: :not_found, path: path } unless File.file?(path)
        return { status: :not_readable, path: path } unless File.readable?(path)

        stat = File.stat(path)
        base = { path: path, bytes: stat.size, mtime: stat.mtime.iso8601 }
        return base.merge(status: :too_large) if stat.size > max_bytes

        total = blank = comments = valid = invalid = duplicates = 0
        truncated = false
        kinds = Hash.new(0)
        reasons = Hash.new(0)
        samples = []
        hidden = Hash.new(0)
        source_sections = []
        source_redundancy = Hash.new(0)
        seen = Set.new

        note_invalid = lambda do |line_no, reason|
          invalid += 1
          reasons[reason] += 1
          samples << [line_no, reason] if samples.length < MAX_INVALID_SAMPLES
        end

        File.open(path, 'r:UTF-8') do |file|
          file.each_line do |raw|
            if total >= MAX_LINES
              truncated = true
              break
            end
            total += 1

            unless raw.valid_encoding?
              note_invalid.call(total, :encoding)
              next
            end
            if total == 1 && raw.start_with?("\uFEFF")
              hidden[:bom] += 1
              raw = raw.sub(/\A\uFEFF/, '')
            end
            hidden[:crlf] += 1 if raw.include?("\r")
            hidden[:nbsp] += 1 if raw.match?(/[\u00A0\u200B-\u200D\u2060\uFEFF]/)
            hidden[:control] += 1 if raw.match?(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/)
            hidden[:trailing_space] += 1 if raw.chomp.match?(/[ \t]+\z/)

            marker = source_marker(raw)
            source_sections << marker if marker && !marker.empty?
            if (match = raw.match(/^\s*#\s*Ignored duplicates:\s*(\d+)/i))
              source_redundancy[:ignored_duplicates] += match[1].to_i
            elsif (match = raw.match(/^\s*#\s*Ignored due to overlapping local patterns:\s*(\d+)/i))
              source_redundancy[:overlapping_patterns] += match[1].to_i
            elsif (match = raw.match(/^\s*#\s*Ignored entries due to the allowlist:\s*(\d+)/i))
              source_redundancy[:allowlist_excluded] += match[1].to_i
            end

            status, detail, key = classify(raw)
            case status
            when :blank then blank += 1
            when :comment then comments += 1
            when :invalid then note_invalid.call(total, detail)
            else
              valid += 1
              kinds[detail] += 1
              duplicates += 1 unless seen.add?(key)
            end
          end
        end

        base.merge(
          status: :ok,
          truncated: truncated,
          total_lines: total,
          blank: blank,
          comments: comments,
          candidates: valid + invalid,
          valid: valid,
          unique_valid: seen.size,
          duplicates: duplicates,
          invalid: invalid,
          invalid_by_reason: reasons,
          invalid_samples: samples,
          hidden_chars: hidden,
          kinds: kinds,
          provenance: {
            source_sections: source_sections.length,
            sources: source_sections.uniq,
            age_days: source_age_days(stat.mtime),
            source_redundancy: source_redundancy
          }
        )
      rescue Errno::EACCES
        { status: :not_readable, path: path }
      rescue StandardError => e
        Logger.warn("Audit du fichier de blocage : #{e.class}")
        { status: :error, path: path }
      end
    end

    module DNSCryptConfigAudit
      CACHE_FILE = File.join(Config::CACHE_DIR, 'dnscrypt_config_audit.json').freeze
      CONFIG_PATHS = [
        '/usr/local/etc/dnscrypt-proxy.toml',
        '/opt/homebrew/etc/dnscrypt-proxy.toml'
      ].freeze
      MAX_CONFIG_BYTES = 1_048_576
      BLOCKLIST_STATUS_LABELS = {
        'not_found' => 'introuvable',
        'not_readable' => 'illisible sans privilège',
        'too_large' => 'trop volumineux ; audit ignoré',
        'error' => 'erreur de lecture',
        'not_configured' => 'non configuré',
        'skipped' => 'non analysé'
      }.freeze
      HIDDEN_LABELS = {
        bom: 'BOM UTF-8',
        crlf: 'fins de ligne CR/CRLF',
        nbsp: 'espaces insécables / largeur nulle',
        control: 'caractères de contrôle',
        trailing_space: 'espaces en fin de ligne'
      }.freeze
      REASON_LABELS = {
        hosts_format: 'format hosts',
        bad_label: 'nom invalide',
        bad_charset: 'caractères invalides',
        syntax: 'syntaxe',
        encoding: 'encodage'
      }.freeze

      module_function

      def section(node, *keys)
        keys.each do |key|
          return nil unless node.is_a?(Hash)

          node = node[key]
        end
        node.is_a?(Hash) ? node : nil
      end

      def string_list(value)
        return nil unless value.is_a?(Array) && value.all? { |item| item.is_a?(String) }

        value
      end

      def parse_routes(value, issues)
        return [] if value.nil?

        unless value.is_a?(Array)
          issues << 'routes : tableau attendu'
          return []
        end

        routes = []
        value.each_with_index do |entry, index|
          name = entry.is_a?(Hash) ? entry['server_name'] : nil
          via = entry.is_a?(Hash) ? string_list(entry['via']) : nil
          if name.is_a?(String) && via
            routes << { server_name: name, via: via }
          else
            issues << "route n°#{index + 1} : server_name/via invalides"
          end
        end
        routes
      end

      def dnscry_source_active?(doc)
        sources = section(doc, 'sources')
        return false unless sources

        sources.any? do |name, conf|
          next false unless conf.is_a?(Hash)

          urls = conf['urls'].is_a?(Array) ? conf['urls'] : []
          name.to_s.match?(/dnscry/i) || urls.any? { |url| url.to_s.match?(/dnscry\.pt/i) }
        end
      end

      def parse_config(text, config_path = nil, audit_blocklist: true)
        begin
          doc = MiniToml.parse(text)
        rescue MiniToml::ParseError => e
          return { status: :parse_error, config_path: config_path, parse_error: e.message }
        end

        issues = []

        raw_servers = doc['server_names']
        servers = string_list(raw_servers)
        issues << 'server_names : tableau de chaînes attendu' if raw_servers && servers.nil?
        servers ||= []

        raw_strategy = doc['lb_strategy']
        strategy = raw_strategy.is_a?(String) ? raw_strategy : nil
        issues << 'lb_strategy : chaîne attendue' if raw_strategy && strategy.nil?

        anonymized = section(doc, 'anonymized_dns')
        routes = parse_routes(anonymized && anonymized['routes'], issues)

        listen = string_list(doc['listen_addresses'])
        blocked = section(doc, 'blocked_names')
        log_raw = blocked && blocked['log_file']
        log_raw = nil unless log_raw.is_a?(String) && !log_raw.empty?
        log_file = log_raw && config_path ? File.expand_path(log_raw, File.dirname(config_path)) : log_raw
        file_raw = blocked && blocked['blocked_names_file']
        file_raw = nil unless file_raw.is_a?(String) && !file_raw.empty?
        blocked_file = if file_raw && config_path
                         File.expand_path(file_raw, File.dirname(config_path))
                       else
                         file_raw
                       end
        blocklist = if blocked_file.nil?
                      { status: :not_configured }
                    elsif audit_blocklist
                      DNSCryptBlocklist.audit(blocked_file)
                    else
                      { status: :skipped, path: blocked_file }
                    end

        {
          status: :ok,
          config_path: config_path,
          server_names: servers,
          lb_strategy: strategy,
          anonymized_routes: routes,
          dnscry_pt_source_active: dnscry_source_active?(doc),
          blocked_names_section_active: !blocked.nil?,
          blocked_names_file: blocked_file,
          blocked_log_file: log_file,
          listen_addresses: listen || [],
          blocklist: blocklist,
          issues: issues
        }
      end

      def locate_config
        CONFIG_PATHS.find { |path| File.file?(path) }
      end

      # Indices de lancement via ps ; absence d'argument -config ≠ fichier par
      # défaut prouvé (wrapper possible).
      def runtime_process_evidence(command_output = nil)
        output = command_output
        if output.nil?
          result = Infrastructure::CommandExecutor.safe_run('ps', '-axo', 'pid=,command=', timeout: Config::TIMEOUT_FAST)
          output = result[:stdout].to_s
        end
        processes = output.to_s.lines.each_with_object([]) do |line, found|
          match = line.strip.match(/\A(\d+)\s+(.+)\z/)
          next unless match
          command = match[2]
          next unless File.basename(command.split(/\s+/, 2).first.to_s).match?(/\Adnscrypt-proxy\z/i)

          args = begin
            Shellwords.split(command)
          rescue ArgumentError
            []
          end
          config = nil
          args.each_with_index do |arg, index|
            if %w[-config --config].include?(arg)
              config = args[index + 1] if args[index + 1] && !args[index + 1].start_with?('-')
              break
            elsif arg.start_with?('-config=', '--config=')
              config = arg.split('=', 2)[1]
              break
            end
          end
          found << { pid: match[1].to_i, config_path: config }
        end
        explicit = processes.map { |item| item[:config_path] }.compact.uniq
        { status: :ok, process_count: processes.length,
          pids: processes.map { |item| item[:pid] }, explicit_config_paths: explicit,
          config_argument_visible: !explicit.empty? }
      rescue StandardError => e
        Logger.warn("Détection runtime DNSCrypt : #{e.class}")
        { status: :unavailable, process_count: nil, pids: [], explicit_config_paths: [], config_argument_visible: false }
      end

      def run!
        path = locate_config
        return { status: :not_found, checked_at: Time.now.iso8601 } unless path

        stat = File.stat(path)
        return { status: :too_large, config_path: path, checked_at: Time.now.iso8601 } if stat.size > MAX_CONFIG_BYTES
        return { status: :not_readable, config_path: path, checked_at: Time.now.iso8601 } unless File.readable?(path)

        parsed = parse_config(File.read(path), path)
        parsed.merge(checked_at: Time.now.iso8601,
                     runtime_process: runtime_process_evidence)
      rescue Errno::EACCES
        { status: :not_readable, config_path: path, checked_at: Time.now.iso8601 }
      rescue StandardError => e
        Logger.warn("Audit DNSCrypt en lecture seule : #{e.class}")
        { status: :error, config_path: path, checked_at: Time.now.iso8601 }
      end

      def fmt_int(value)
        value.to_i.to_s.reverse.scan(/\d{1,3}/).join(' ').reverse
      end

      def fmt_size(bytes)
        megabytes = bytes.to_f / 1_048_576
        megabytes >= 0.1 ? format('%.1f Mo', megabytes).tr('.', ',') : format('%d o', bytes.to_i)
      end

      def blocklist_lines(blocklist)
        return ['-- Blocage local : section active • fichier non analysé'] unless blocklist.is_a?(Hash)

        get = ->(key) { blocklist.key?(key) ? blocklist[key] : blocklist[key.to_s] }
        status = get.call(:status).to_s
        lines = []

        unless status == 'ok'
          lines << "-- Blocage local : section active • fichier #{BLOCKLIST_STATUS_LABELS.fetch(status, status)}"
          lines << "-- Fichier de blocage : #{get.call(:path)}" if get.call(:path)
          return lines
        end

        lines << '-- Blocage local : section active • fichier lisible'
        lines << "-- Fichier : #{get.call(:path)} • #{fmt_size(get.call(:bytes))} • modifié #{get.call(:mtime)}"
        lines << "-- Lignes : #{fmt_int(get.call(:total_lines))} au total • #{fmt_int(get.call(:candidates))} entrées" \
                 " • #{fmt_int(get.call(:comments))} commentaires • #{fmt_int(get.call(:blank))} vides"
        lines << "-- Entrées valides : #{fmt_int(get.call(:unique_valid))} uniques • " \
                 "#{fmt_int(get.call(:duplicates))} doublon(s) (#{fmt_int(get.call(:valid))} au total)"

        provenance = get.call(:provenance)
        if provenance.is_a?(Hash)
          source_count = (provenance[:source_sections] || provenance['source_sections']).to_i
          age_days = provenance[:age_days] || provenance['age_days']
          age_label = age_days.nil? ? 'âge indisponible' : "âge du fichier : #{fmt_int(age_days)} j"
          lines << "-- Provenance : #{source_count} section(s) source • #{age_label}"
          redundancy = provenance[:source_redundancy] || provenance['source_redundancy'] || {}
          dupes = redundancy[:ignored_duplicates] || redundancy['ignored_duplicates'] || 0
          overlaps = redundancy[:overlapping_patterns] || redundancy['overlapping_patterns'] || 0
          allowlisted = redundancy[:allowlist_excluded] || redundancy['allowlist_excluded'] || 0
          lines << "-- Redondance déclarée : #{fmt_int(dupes)} doublon(s) ignoré(s) • #{fmt_int(overlaps)} chevauchement(s) • #{fmt_int(allowlisted)} entrée(s) allowlist écartée(s)"
          sources = Array(provenance[:sources] || provenance['sources'])
          if sources.empty?
            lines << '-- Sources : aucun marqueur « Blocklist from … » détecté'
          else
            sources.first(5).each do |source|
              safe_source = source.to_s.gsub(/[\r\n\t]/, ' ')[0, 100]
              lines << "-- Source : #{safe_source}"
            end
            lines << "-- … et #{fmt_int(sources.length - 5)} autre(s)" if sources.length > 5
          end
        else
          lines << '-- Provenance : marqueurs de source non analysés'
        end

        invalid = get.call(:invalid).to_i
        if invalid.zero?
          lines << '-- Entrées invalides : 0'
        else
          reasons = get.call(:invalid_by_reason) || {}
          detail = reasons.map { |reason, count| "#{REASON_LABELS.fetch(reason.to_sym, reason)} ×#{count}" }.join(', ')
          lines << "-- Entrées invalides : #{fmt_int(invalid)} (#{detail})"
          samples = Array(get.call(:invalid_samples)).map do |line_no, reason|
            "l.#{line_no} (#{REASON_LABELS.fetch(reason.to_sym, reason)})"
          end
          lines << "-- Lignes à vérifier : #{samples.join(', ')}" unless samples.empty?
        end

        hidden = (get.call(:hidden_chars) || {}).map { |kind, count| [kind.to_sym, count.to_i] }.select { |_, count| count.positive? }
        unless hidden.empty?
          detail = hidden.map { |kind, count| "#{HIDDEN_LABELS.fetch(kind, kind)} ×#{fmt_int(count)}" }.join(', ')
          lines << "-- Caractères cachés (informatif) : #{detail}"
        end

        lines << "-- Analyse tronquée à #{fmt_int(DNSCryptBlocklist::MAX_LINES)} lignes" if get.call(:truncated)
        lines << '-- Validité selon une grammaire approchée ; chargement réel par dnscrypt-proxy non prouvé'
        lines
      end

      def menu_lines(data)
        return ['-- DNSCrypt : audit non effectué (action manuelle)'] unless data.is_a?(Hash)

        case data[:status] || data['status']
        when :not_found, 'not_found'
          return ['-- DNSCrypt : configuration Homebrew introuvable']
        when :not_readable, 'not_readable'
          return ['-- DNSCrypt : configuration présente mais illisible sans privilège']
        when :too_large, 'too_large'
          return ['-- DNSCrypt : fichier trop volumineux ; audit ignoré']
        when :error, 'error'
          return ['-- DNSCrypt : audit en erreur ; aucune conclusion']
        when :parse_error, 'parse_error'
          return [
            '-- DNSCrypt : configuration non analysable ; aucune conclusion',
            "-- Détail TOML : #{data[:parse_error] || data['parse_error']}",
            '-- Audit manuel • aucun changement • aucun effet sur le score'
          ]
        end

        get = ->(key) { data.key?(key) ? data[key] : data[key.to_s] }
        lines = ["-- DNSCrypt — audit en lecture seule • #{get.call(:checked_at) || 'date inconnue'}"]
        config_path = get.call(:config_path)
        lines << "-- Configuration déclarée : #{config_path || 'chemin inconnu'}"

        runtime = get.call(:runtime_process) || {}
        runtime_get = ->(key) { runtime.key?(key) ? runtime[key] : runtime[key.to_s] }
        case runtime_get.call(:status).to_s
        when 'ok'
          count = runtime_get.call(:process_count).to_i
          pids = Array(runtime_get.call(:pids))
          lines << "-- Processus dnscrypt-proxy : #{count.positive? ? "détecté • PID #{pids.join(', ')}" : 'non détecté par ps'}"
          explicit = Array(runtime_get.call(:explicit_config_paths))
          if explicit.empty?
            lines << '-- Configuration runtime : argument -config non visible ; fichier effectivement chargé indéterminé'
          else
            explicit.each do |runtime_path|
              relation = config_path && File.expand_path(runtime_path) == File.expand_path(config_path) ? 'identique au fichier audité' : 'DIFFÉRENT du fichier audité'
              lines << "-- Configuration runtime (argument du processus) : #{runtime_path} • #{relation}"
            end
          end
        else
          lines << '-- Processus dnscrypt-proxy : information runtime indisponible'
        end

        servers = Array(get.call(:server_names))
        lines << "-- Serveurs déclarés : #{servers.empty? ? 'non lus / absents' : servers.join(', ')}"
        strategy = get.call(:lb_strategy)
        lines << "-- Load balancing : #{strategy || 'non configuré / non lu'}"

        routes = Array(get.call(:anonymized_routes))
        if routes.empty?
          lines << '-- Routes anonymisées : aucune route active lue'
        else
          routes.each do |route|
            name = route[:server_name] || route['server_name'] || 'serveur inconnu'
            via = Array(route[:via] || route['via'])
            lines << "-- Route #{name} via : #{via.empty? ? 'aucun relais lu' : via.join(', ')}"
          end
        end

        lines << "-- DNSCry.pt : source #{get.call(:dnscry_pt_source_active) ? 'active' : 'désactivée / absente'}"
        if get.call(:blocked_names_section_active)
          lines.concat(blocklist_lines(get.call(:blocklist)))
        else
          lines << '-- Blocage local : section [blocked_names] non détectée'
        end

        Array(get.call(:issues)).first(5).each do |issue|
          lines << "-- ⚠️ Point d'attention : #{issue}"
        end

        lines << '-- Limite : configuration déclarée seulement ; usage macOS, chaînage et chiffrement amont non prouvés'
        lines << '-- Audit manuel • aucun changement • aucun effet sur le score'
        lines
      end
    end

    # Sonde manuelle du blocage DNSCrypt (v6.1.2) : lecture seule, aucun nom
    # de domaine affiché/écrit ; seuls les numéros de ligne sont conservés.
    module DNSCryptBlockProbe
      CACHE_FILE = File.join(Config::CACHE_DIR, 'dnscrypt_block_probe.json').freeze
      SAMPLE_SIZE = 8
      CONTROL_DOMAIN = 'example.com'
      DEFAULT_HOST = '127.0.0.1'
      DEFAULT_PORT = 53
      BLOCKED = %i[blocked_hinfo blocked_null_ip].freeze
      OUTCOME_LABELS = {
        blocked_hinfo: 'bloquée (réponse HINFO locale)',
        blocked_null_ip: 'bloquée (adresse nulle)',
        refused: 'REFUSED (compatible avec un blocage, non prouvé)',
        resolved: 'résolue (adresse réelle)',
        nxdomain: 'NXDOMAIN (non concluant)',
        empty: 'NOERROR sans adresse (non concluant)',
        servfail: 'SERVFAIL (non concluant)',
        dns_error: 'erreur DNS (non concluante)',
        timeout: 'délai dépassé',
        no_answer: 'aucune réponse'
      }.freeze
      VERDICT_LINES = {
        blocking_observed: 'Blocage observé : toutes les entrées échantillonnées sont bloquées ou refusées',
        blocking_not_observed: 'Blocage NON observé : aucune entrée échantillonnée n\'est bloquée et au moins une se résout normalement',
        partial: 'Résultat partiel : seules certaines entrées échantillonnées sont bloquées',
        inconclusive: 'Résultat non concluant : réponses ni bloquées ni clairement résolues',
        control_failed: 'Témoin neutre sans adresse : résolveur injoignable ou muet, aucune conclusion',
        no_sample: 'Aucune entrée « domaine » simple exploitable dans le fichier : aucune conclusion'
      }.freeze

      module_function

      def null_address?(value)
        value.to_s == '0.0.0.0' || value.to_s.match?(/\A[0:]+\z/)
      end

      # Classe une réponse dig (+noall +comments +answer). Le motif est stable,
      # sans jamais conserver le nom interrogé.
      def classify_response(text)
        source = text.to_s
        parsed = Infrastructure::PortProcessResolver.parse_dig_result(source)
        answer_lines = source.each_line.select { |line| line.match?(/\sIN\s+(?:A|AAAA|HINFO)\s/) }
        hinfo = answer_lines.any? { |line| line.match?(/\sIN\s+HINFO\s/) }
        addresses = answer_lines.map do |line|
          fields = line.split
          fields[-1] if fields.length >= 5 && %w[A AAAA].include?(fields[-2])
        end.compact

        outcome = case parsed[:outcome]
                  when :timeout then :timeout
                  when :no_response then :no_answer
                  when :refused then :refused
                  when :servfail then :servfail
                  when :dns_error then parsed[:status] == 'NXDOMAIN' ? :nxdomain : :dns_error
                  when :noerror
                    if hinfo then :blocked_hinfo
                    elsif addresses.empty? then :empty
                    elsif addresses.all? { |address| null_address?(address) } then :blocked_null_ip
                    else :resolved
                    end
                  else :no_answer
                  end
        { outcome: outcome, query_time_ms: parsed[:query_time_ms] }
      rescue StandardError
        { outcome: :no_answer, query_time_ms: nil }
      end

      # Échantillon déterministe (réservoir à graine fixe) d'entrées « domaine »
      # simples ; retourne [numéro_de_ligne, nom], noms en mémoire.
      def sample_entries(path, size: SAMPLE_SIZE)
        stat = File.stat(path)
        rng = Random.new(stat.size ^ stat.mtime.to_i)
        reservoir = []
        seen = Set.new
        eligible = 0
        line_no = 0
        File.open(path, 'r:UTF-8') do |file|
          file.each_line do |raw|
            break if line_no >= DNSCryptBlocklist::MAX_LINES

            line_no += 1
            next unless raw.valid_encoding?

            raw = raw.sub(/\A\uFEFF/, '') if line_no == 1
            status, genre, key = DNSCryptBlocklist.classify(raw)
            next unless status == :valid && genre == :domain && !key.include?('@')

            name = key.chomp('.')
            next unless name.include?('.') && seen.add?(name)

            eligible += 1
            if reservoir.length < size
              reservoir << [line_no, name]
            else
              slot = rng.rand(eligible)
              reservoir[slot] = [line_no, name] if slot < size
            end
          end
        end
        { entries: reservoir.sort_by(&:first), eligible: eligible }
      end

      def default_runner
        lambda do |host, port, name|
          Infrastructure::CommandExecutor.run(*Infrastructure::NetEndpoint.dig_command(host, port, name),
                                              timeout: 2.8)
        end
      end

      def verdict(results, control)
        return :control_failed unless control && control[:outcome] == :resolved
        return :no_sample if results.empty?

        blocked = results.count { |item| BLOCKED.include?(item[:outcome]) || item[:outcome] == :refused }
        resolved = results.count { |item| item[:outcome] == :resolved }
        return :blocking_observed if blocked == results.length
        return :blocking_not_observed if blocked.zero? && resolved.positive?
        return :partial if blocked.positive?

        :inconclusive
      end

      def file_facts(path)
        return nil unless path.is_a?(String) && File.file?(path)

        stat = File.stat(path)
        { bytes: stat.size, mtime: stat.mtime.iso8601 }
      rescue StandardError
        nil
      end

      # host/port : endpoint DNSCrypt ; runner : injectable pour les tests.
      def evaluate(blocklist_path, host: DEFAULT_HOST, port: DEFAULT_PORT, runner: nil, log_path: nil)
        runner ||= default_runner
        base = { tested_at: Time.now.iso8601, host: host, port: port, score_impact: 0,
                 blocklist_path: blocklist_path, blocklist_facts: file_facts(blocklist_path) }
        unless blocklist_path.is_a?(String) && File.file?(blocklist_path) && File.readable?(blocklist_path)
          return base.merge(status: :no_blocklist, verdict: :no_sample, results: [], eligible: 0)
        end

        sampled = sample_entries(blocklist_path)
        probe = lambda do |name|
          response = runner.call(host, port, name)
          classify_response(response[:stdout].to_s + "\n" + response[:stderr].to_s)
        end
        control = probe.call(CONTROL_DOMAIN)
        results = sampled[:entries].map do |line_no, name|
          probe.call(name).merge(line: line_no)
        end
        base.merge(
          status: :ok, control: control, results: results, eligible: sampled[:eligible],
          verdict: verdict(results, control), block_log: file_facts(log_path)
        )
      rescue StandardError => e
        Logger.warn("Sonde de blocage DNSCrypt : #{e.class}")
        base.merge(status: :error, verdict: :inconclusive, results: [], eligible: 0)
      end

      def run!
        path = DNSCryptConfigAudit.locate_config
        return { status: :no_config, tested_at: Time.now.iso8601, results: [] } unless path

        parsed = DNSCryptConfigAudit.parse_config(File.read(path), path, audit_blocklist: false)
        return { status: :parse_error, tested_at: Time.now.iso8601, results: [] } unless parsed[:status] == :ok

        # split_host_port gère IPv4, [ipv6]:port et IPv6 nu ; écoute explicite
        # 127.0.0.1:<port> seule retenue.
        endpoint = Array(parsed[:listen_addresses])
                   .map { |item| Infrastructure::NetEndpoint.split_host_port(item) }
                   .find { |host, port| host == '127.0.0.1' && port }
        endpoint = endpoint && endpoint.last
        data = evaluate(parsed[:blocked_names_file], port: (endpoint || DEFAULT_PORT).to_i,
                                                     log_path: parsed[:blocked_log_file])
        data[:config_path] = path
        Infrastructure::SecureDiskCache.write_json(CACHE_FILE, data)
        JSON.parse(JSON.generate(data))
      rescue StandardError => e
        Logger.warn("Sonde de blocage DNSCrypt (config) : #{e.class}")
        { status: :error, tested_at: Time.now.iso8601, results: [] }
      end

      def latest
        Infrastructure::SecureDiskCache.read_json(CACHE_FILE, ttl: 10 * 365 * 24 * 60 * 60)
      rescue StandardError
        nil
      end

      def menu_lines(data)
        return ['-- Blocage DNSCrypt : JAMAIS TESTÉ (action manuelle)'] unless data.is_a?(Hash)

        get = ->(key) { data.key?(key) ? data[key] : data[key.to_s] }
        case get.call(:status).to_s
        when 'no_config' then return ['-- Blocage DNSCrypt : configuration Homebrew introuvable']
        when 'parse_error' then return ['-- Blocage DNSCrypt : configuration non analysable ; aucune conclusion']
        when 'no_blocklist' then return ['-- Blocage DNSCrypt : aucun fichier de blocage lisible ; aucune conclusion']
        when 'error' then return ['-- Blocage DNSCrypt : sonde en erreur ; aucune conclusion']
        end

        lines = ["-- Sonde du blocage DNSCrypt • #{get.call(:tested_at) || 'date inconnue'} • #{get.call(:host)}:#{get.call(:port)}"]
        lines << "-- Configuration lue : #{get.call(:config_path)}" if get.call(:config_path)
        blocklist_path = get.call(:blocklist_path)
        lines << "-- Fichier effectivement sondé : #{blocklist_path || 'non déterminé'}"
        facts = get.call(:blocklist_facts)
        if facts.is_a?(Hash)
          bytes = facts[:bytes] || facts['bytes']
          mtime = facts[:mtime] || facts['mtime']
          lines << "-- Fichier sondé : #{DNSCryptConfigAudit.fmt_size(bytes)} • modifié #{mtime}"
        end
        control = get.call(:control) || {}
        control_outcome = (control[:outcome] || control['outcome']).to_s
        lines << "-- Témoin neutre : #{OUTCOME_LABELS.fetch(control_outcome.to_sym, control_outcome)}" unless control_outcome.empty?

        results = Array(get.call(:results))
        lines << "-- Échantillon : #{results.length} entrée(s) sur #{DNSCryptConfigAudit.fmt_int(get.call(:eligible))} éligibles (noms non affichés)"
        results.each do |item|
          outcome = (item[:outcome] || item['outcome']).to_s
          line_no = item[:line] || item['line']
          lines << "---- l.#{line_no} : #{OUTCOME_LABELS.fetch(outcome.to_sym, outcome)}"
        end

        unclear = results.count { |item| %w[nxdomain empty servfail dns_error timeout no_answer].include?((item[:outcome] || item['outcome']).to_s) }
        verdict_key = get.call(:verdict).to_s.to_sym
        lines << "-- #{get.call(:verdict).to_s.empty? ? 'Verdict absent' : VERDICT_LINES.fetch(verdict_key, verdict_key.to_s)}"

        facts = get.call(:block_log)
        if facts.is_a?(Hash)
          bytes = (facts[:bytes] || facts['bytes']).to_i
          mtime = facts[:mtime] || facts['mtime']
          lines << "-- Journal de blocage : #{DNSCryptConfigAudit.fmt_size(bytes)} • modifié #{mtime} (taille seulement, contenu non lu)"
        end

        if verdict_key == :blocking_not_observed
          lines << "-- #{unclear} entrée(s) non concluante(s) (NXDOMAIN, vide, délai) : probablement mortes ou filtrées en amont" if unclear.positive?
          lines << '-- À vérifier (causes non établies) : le PID qui écoute sur ce port est-il celui qui a chargé la liste (lsof) ?'
          lines << '-- À vérifier : redémarrage après modification, clé blocked_names_file de la bonne section, journal dnscrypt-proxy'
        end
        lines << '-- Limite : un blocage par IP personnalisée (blocked_query_response) n\'est pas distinguable d\'une résolution'
        lines << '-- Les requêtes d\'une entrée non bloquée partent vers le résolveur amont'
        lines << '-- Sonde manuelle • lecture seule • aucun effet sur le score'
        lines
      end
    end

    module ManualDNSProbe
      CACHE_FILE = File.join(Config::CACHE_DIR, 'dns_manual_probe.json').freeze
      RELAYS = [
        { name: 'DNSCrypt', host: '127.0.0.1', port: 53, process: /dnscrypt-proxy/i },
        { name: 'VPN Bypass', host: '127.0.0.1', port: 53530, process: /vpnbypass|com\.geiserx\.vpnbypass/i, optional: true, split: true }
      ].freeze

      module_function

      def catalina?
        result = Infrastructure::CommandExecutor.run('sw_vers', '-productVersion', timeout: 1.0)
        version = result[:stdout].to_s.strip
        version.start_with?('10.15')
      rescue StandardError
        false
      end

      def process_present?(pattern, ps_text)
        ps_text.to_s.each_line.any? { |line| line.match?(pattern) }
      end

      def listener_state(port, netstat_text)
        lines = netstat_text.to_s.each_line.to_a
        tcp = lines.any? { |line| line.match?(/^tcp\S*\s/) && line.match?(/(?:\.|:)#{Regexp.escape(port.to_s)}\s/) && line.include?('LISTEN') }
        udp = lines.any? { |line| line.match?(/^udp\S*\s/) && line.match?(/(?:\.|:)#{Regexp.escape(port.to_s)}\s/) }
        return :observed if tcp || udp
        :not_observed
      end

      # Ports loopback du résolveur par défaut depuis scutil --dns ; le port
      # détecté ne prouve ni propriétaire ni chaînage.
      def system_resolver_endpoints(scutil_text)
        snapshot = Struct.new(:scutil_dns).new(scutil_text.to_s)
        Infrastructure::AdvancedDNSResolver.new(snapshot).resolver_endpoints.select do |endpoint|
          endpoint[:default] && IPAddr.new(endpoint[:ip].to_s).loopback?
        rescue StandardError
          false
        end.uniq { |endpoint| [endpoint[:ip], endpoint[:port]] }
      rescue StandardError
        []
      end

      # Tous les endpoints annoncés par scutil --dns (défaut, domaines, interfaces).
      def scutil_endpoints(scutil_text)
        snapshot = Struct.new(:scutil_dns).new(scutil_text.to_s)
        Infrastructure::AdvancedDNSResolver.new(snapshot).resolver_endpoints
      rescue StandardError
        []
      end

      # nameserver[0] + port du résolveur par défaut (v6.1.9), détectés dynamiquement.
      def primary_system_endpoint(scutil_text)
        snapshot = Struct.new(:scutil_dns).new(scutil_text.to_s)
        Infrastructure::AdvancedDNSResolver.new(snapshot).primary_resolver_endpoint
      rescue StandardError
        nil
      end

      def domain_in_scope?(name, domains)
        host = name.to_s.downcase.chomp('.')
        Array(domains).any? do |domain|
          suffix = domain.to_s.downcase.chomp('.')
          !suffix.empty? && (host == suffix || host.end_with?(".#{suffix}"))
        end
      end

      # REFUSED d'un relais scoped/split pour un nom hors de ses domaines : c'est le
      # comportement attendu, pas une erreur bloquante. REFUSED dans un domaine
      # ciblé, ou sur un résolveur par défaut, reste une anomalie à expliquer.
      def refused_expected?(outcome, relay, endpoints, queried_name)
        return false unless outcome == :refused

        endpoint = Array(endpoints).find { |item| item[:ip] == relay[:host] && item[:port] == relay[:port] }
        domains = endpoint ? Array(endpoint[:domains]) : []
        scoped = endpoint ? (!endpoint[:default] && (!domains.empty? || !Array(endpoint[:ifaces]).empty?)) : false
        return false unless scoped || relay[:split] == true

        !domain_in_scope?(queried_name, domains)
      end

      def parse_probe(text)
        parsed = Infrastructure::PortProcessResolver.parse_dig_result(text)
        status = parsed[:status]
        addresses = text.to_s.each_line.map do |line|
          fields = line.split
          next unless fields.length >= 5 && %w[A AAAA].include?(fields[-2])
          value = fields[-1]
          value if value.match?(/\A(?:\d{1,3}\.){3}\d{1,3}\z|\A[0-9a-f:]+\z/i)
        end.compact.uniq
        parsed.merge(addresses: addresses, resolution: addresses.empty? ? :no_address : :address_obtained,
                     status: status || (parsed[:outcome] == :timeout ? 'TIMEOUT' : 'NO_RESPONSE'))
      rescue StandardError
        { status: 'ERROR', outcome: :error, addresses: [], resolution: :not_verified,
          query_time_ms: nil, encrypted_upstream: nil }
      end

      def run!
        ps = Infrastructure::CommandExecutor.run('ps', '-axo', 'pid,command', timeout: 1.5)[:stdout].to_s
        tcp = Infrastructure::CommandExecutor.run('netstat', '-anv', '-p', 'tcp', timeout: 1.5)[:stdout].to_s
        udp = Infrastructure::CommandExecutor.run('netstat', '-anv', '-p', 'udp', timeout: 1.5)[:stdout].to_s
        combined_netstat = tcp + "\n" + udp
        scutil = Infrastructure::CommandExecutor.run('scutil', '--dns', timeout: 1.5)[:stdout].to_s
        system_endpoints = system_resolver_endpoints(scutil)
        all_endpoints = scutil_endpoints(scutil)
        primary = primary_system_endpoint(scutil)
        results = []
        RELAYS.each do |relay|
          if relay[:optional] && catalina?
            results << { name: relay[:name], host: relay[:host], port: relay[:port], applicable: false,
                         process: :not_required, listener: :not_required, status: 'NON APPLICABLE (CATALINA)',
                         resolution: :not_required, addresses: [], chain: :not_demonstrated,
                         encrypted_upstream: :not_demonstrated }
            next
          end
          present = process_present?(relay[:process], ps)
          listener = listener_state(relay[:port], combined_netstat)
          command = Infrastructure::NetEndpoint.dig_command(relay[:host], relay[:port], 'www.iana.org')
          response = Infrastructure::CommandExecutor.run(*command, timeout: 2.8)
          parsed = parse_probe(response[:stdout].to_s + "\n" + response[:stderr].to_s)
          parsed[:status] = 'ERROR' if !response[:success] && parsed[:status] == 'NO_RESPONSE' && !response[:stderr].to_s.match?(/timeout/i)
          results << {
            name: relay[:name], host: relay[:host], port: relay[:port], applicable: true,
            process: present ? :detected : :absent,
            listener: listener, status: parsed[:status], outcome: parsed[:outcome],
            refused_expected: refused_expected?(parsed[:outcome], relay, all_endpoints, 'www.iana.org'),
            resolution: parsed[:resolution], addresses: parsed[:addresses],
            query_time_ms: parsed[:query_time_ms], chain: :not_demonstrated,
            encrypted_upstream: :not_demonstrated
          }
        end
        # Sonde en plus du port Viscosity configuré : celui réellement annoncé
        # comme résolveur loopback par défaut par macOS (scutil --dns).
        system_endpoints.each do |endpoint|
          next if RELAYS.any? { |relay| relay[:host] == endpoint[:ip] && relay[:port] == endpoint[:port] }
          port = endpoint[:port].to_i
          listener = listener_state(port, combined_netstat)
          command = Infrastructure::NetEndpoint.dig_command(endpoint[:ip], port, 'www.iana.org')
          response = Infrastructure::CommandExecutor.run(*command, timeout: 2.8)
          parsed = parse_probe(response[:stdout].to_s + "\n" + response[:stderr].to_s)
          parsed[:status] = 'ERROR' if !response[:success] && parsed[:status] == 'NO_RESPONSE' && !response[:stderr].to_s.match?(/timeout/i)
          results << {
            name: 'Résolveur système (défaut)', host: endpoint[:ip], port: port,
            applicable: true, role: :system_default, process: :not_attributed,
            primary: !primary.nil? && primary[:ip] == endpoint[:ip] && primary[:port] == port,
            listener: listener, status: parsed[:status], outcome: parsed[:outcome],
            resolution: parsed[:resolution], addresses: parsed[:addresses],
            query_time_ms: parsed[:query_time_ms], chain: :not_demonstrated,
            encrypted_upstream: :not_demonstrated
          }
        end
        data = { tested_at: Time.now.iso8601, domain: 'www.iana.org', relays: results,
                 system_resolvers: system_endpoints, primary_resolver: primary, viscosity_configured_port: nil,
                 score_impact: 0, chain_proof: false, encrypted_upstream_proof: false }
        Infrastructure::SecureDiskCache.write_json(CACHE_FILE, data)
        JSON.parse(JSON.generate(data))
      end

      def latest
        Infrastructure::SecureDiskCache.read_json(CACHE_FILE, ttl: 10 * 365 * 24 * 60 * 60)
      rescue StandardError
        nil
      end

      def menu_lines(data)
        return ['-- Relais DNS : JAMAIS TESTÉS'] unless data.is_a?(Hash) && data['relays'].is_a?(Array)
        lines = ["-- Dernier test : #{data['tested_at']} • www.iana.org"]
        endpoints = Array(data['system_resolvers'])
        if endpoints.empty?
          lines << "-- Résolveur système par défaut : port loopback non identifié (scutil --dns indisponible ou sans endpoint loopback)"
        else
          primary = data['primary_resolver'].is_a?(Hash) ? data['primary_resolver'] : {}
          endpoints.each do |endpoint|
            ip = endpoint['ip'] || endpoint[:ip]
            port = endpoint['port'] || endpoint[:port]
            main = !primary.empty? && primary['ip'] == ip && primary['port'].to_i == port.to_i
            lines << "-- Résolveur système par défaut : #{ip}:#{port} (scutil --dns#{main ? ', nameserver[0]' : ''})"
          end
        end
        lines << '-- Viscosity : aucun port DNS fixe supposé ; consulter les endpoints macOS ci-dessus'
        data['relays'].each do |relay|
          if relay['applicable'] == false
            lines << "-- #{relay['name']} : non applicable sur Catalina"
            next
          end
          proc_label = case relay['process'].to_s
                       when 'detected' then 'processus détecté'
                       when 'absent' then 'processus absent'
                       when 'not_attributed' then 'propriétaire non attribué'
                       else 'processus non déterminé'
                       end
          listen_label = relay['listener'].to_s == 'observed' ? 'écoute constatée' : 'écoute non constatée'
          addresses = Array(relay['addresses']).join(', ')
          resolution = relay['resolution'].to_s == 'address_obtained' ? "IP : #{addresses}" : 'aucune adresse obtenue'
          status_label = relay['refused_expected'] ? 'REFUSED attendu (relais scoped/split, domaine hors périmètre)' : relay['status']
          lines << "-- #{relay['name']} #{relay['host']}:#{relay['port']} : #{status_label} • #{relay['query_time_ms'] || '?'} ms"
          lines << "---- #{proc_label} • #{listen_label} • #{resolution}"
          lines << "---- Chaînage : non démontré • DNS chiffré amont : non démontré"
        end
        lines << '-- Sonde manuelle uniquement • aucun effet sur le score'
        lines
      end
    end

    # Audit DNS multicouche (v6.1.6), opt-in : observations indépendantes
    # (processus, extension, résolveurs) ; aucune ne prouve le chemin d'une requête.
    module DNSStackAudit
      LOCAL_SERVICES = %w[dnscrypt-proxy tor torsocks cloudflared spoofdpi].freeze

      module_function

      def process_observations(ps_text)
        text = ps_text.to_s
        {
          adguard: text.each_line.any? { |line| line.match?(/AdGuard/i) },
          viscosity: text.each_line.any? { |line| line.match?(/Viscosity/i) },
          dnscrypt: text.each_line.any? { |line| line.match?(/dnscrypt-proxy/i) }
        }
      rescue StandardError
        { adguard: nil, viscosity: nil, dnscrypt: nil }
      end

      # Services locaux (ps, nom d'exécutable) ; présence ≠ service utilisé.
      def local_service_observations(ps_text)
        names = ps_text.to_s.each_line.map do |line|
          match = line.match(/\A\s*\d+\s+(\S+)/)
          match && File.basename(match[1])
        end.compact
        LOCAL_SERVICES.each_with_object({}) { |service, memo| memo[service] = names.include?(service) }
      rescue StandardError
        {}
      end

      # Environnement d'exécution (Ruby système ou Homebrew) : information seule.
      def runtime_environment(ruby_path: RbConfig.ruby, path: ENV['PATH'])
        kind = if ruby_path.to_s.start_with?('/usr/bin/')
                 :system
               elsif ruby_path.to_s.match?(%r{\A/(?:opt/homebrew|usr/local)/})
                 :homebrew
               else
                 :other
               end
        { ruby_path: ruby_path.to_s, ruby_version: RUBY_VERSION, ruby_kind: kind,
          path_head: path.to_s.split(File::PATH_SEPARATOR).first(3) }
      rescue StandardError
        { ruby_path: nil, ruby_version: RUBY_VERSION, ruby_kind: :other, path_head: [] }
      end

      def same_ip?(first, second)
        IPAddr.new(first.to_s) == IPAddr.new(second.to_s)
      rescue StandardError
        first.to_s == second.to_s
      end

      # listen_addresses de dnscrypt-proxy (config lue en lecture seule, sans sudo).
      def dnscrypt_listen_config
        path = DNSCryptConfigAudit.locate_config
        return { status: :no_config, addresses: [] } unless path
        return { status: :too_large, addresses: [] } if File.size(path) > DNSCryptConfigAudit::MAX_CONFIG_BYTES
        return { status: :not_readable, addresses: [] } unless File.readable?(path)

        parsed = DNSCryptConfigAudit.parse_config(File.read(path), path, audit_blocklist: false)
        return { status: :parse_error, addresses: [] } unless parsed[:status] == :ok

        { status: :ok, config_path: path, addresses: Array(parsed[:listen_addresses]) }
      rescue StandardError
        { status: :error, addresses: [] }
      end

      # (hôte, port) dans les listen_addresses ? `localhost` = 127.0.0.1 ; port absent = 53.
      def config_listen_match?(endpoint, listen_addresses)
        Array(listen_addresses).any? do |entry|
          host, port = Infrastructure::NetEndpoint.split_host_port(entry)
          next false if host.nil?

          host = '127.0.0.1' if host.casecmp('localhost').zero?
          (port || 53) == endpoint[:port].to_i && same_ip?(host, endpoint[:ip])
        end
      end

      # Déduction (jamais une preuve) si lsof non-root n'attribue pas :
      # permission_limited / not_attributed / unavailable.
      def owner_deduction(endpoint, ownership, listen_addresses, dnscrypt_observed)
        return nil if ownership[:status] == :observed
        return nil unless Infrastructure::NetEndpoint.loopback_host?(endpoint[:ip])
        return nil unless config_listen_match?(endpoint, listen_addresses)

        { config_match: true, inferred_owner: (dnscrypt_observed == true ? 'dnscrypt-proxy' : nil) }
      end

      def primary_resolver(scutil_text)
        snapshot = Struct.new(:scutil_dns).new(scutil_text.to_s)
        Infrastructure::AdvancedDNSResolver.new(snapshot).primary_resolver_endpoint
      rescue StandardError
        nil
      end

      def extension_observation(extension_text)
        text = extension_text.to_s
        matching = text.each_line.select { |line| line.match?(/AdGuard/i) }
        return :not_listed if matching.empty?
        return :activated_enabled if matching.any? { |line| line.match?(/activated/i) && line.match?(/enabled/i) }
        return :listed_state_unknown if matching.any?
        :not_listed
      rescue StandardError
        :unknown
      end

      # Attribution opportuniste loopback via lsof, sans élévation ; sortie
      # vide/partielle ≠ absence de processus.
      def resolver_ownership(endpoints, lsof_result)
        sockets = if lsof_result.is_a?(Hash) && lsof_result[:success]
                    Infrastructure::PortProcessResolver.parse_lsof_network_sockets(lsof_result[:stdout])
                  else
                    []
                  end
        collection = Infrastructure::PortProcessResolver.lsof_collection_status(
          lsof_result, parsed_count: sockets.length
        )
        Array(endpoints).each_with_object({}) do |endpoint, memo|
          ip = endpoint[:ip].to_s
          next unless ip.start_with?('127.') || ip == '::1'
          port = endpoint[:port].to_i
          matches = sockets.select do |socket|
            socket[:local_port] == port &&
              (socket[:local_host].to_s.start_with?('127.') || socket[:local_host] == '::1')
          end
          memo[[ip, port]] = if !matches.empty?
            { status: :observed, owners: matches.map { |socket| { process: socket[:process], pid: socket[:pid], protocol: socket[:protocol] } }.uniq }
          elsif collection == :permission_limited
            { status: :permission_limited, owners: [] }
          elsif collection == :unavailable
            { status: :unavailable, owners: [] }
          else
            { status: :not_attributed, owners: [] }
          end
        end
      rescue StandardError
        {}
      end

      def resolver_observations(scutil_text, lsof_result: nil, listen_addresses: [], dnscrypt_observed: nil,
                                if_index_runner: nil)
        snapshot = Struct.new(:scutil_dns).new(scutil_text.to_s)
        endpoints = Infrastructure::AdvancedDNSResolver.new(snapshot, if_index_runner: if_index_runner).resolver_endpoints
        owners = resolver_ownership(endpoints, lsof_result)
        endpoints.map do |endpoint|
          ownership = owners[[endpoint[:ip], endpoint[:port]]] || { status: :unavailable, owners: [] }
          observation = {
            ip: endpoint[:ip], port: endpoint[:port], default: endpoint[:default],
            domains: Array(endpoint[:domains]), interfaces: Array(endpoint[:ifaces]),
            owner_status: ownership[:status], owners: ownership[:owners]
          }
          deduction = owner_deduction(endpoint, ownership, listen_addresses, dnscrypt_observed)
          deduction ? observation.merge(deduction) : observation
        end
      rescue StandardError
        []
      end

      # Interprète une sortie dig sans confondre réponse DNS et succès de résolution.
      def probe_result(result)
        output = [result[:stdout], result[:stderr]].compact.join("\n")
        status = output[/\bstatus:\s*([A-Z]+)/i, 1]&.upcase
        { command_success: result[:success] == true, responded: !status.nil?, rcode: status,
          status: status || (result[:success] ? 'no_dns_status' : 'command_failed') }
      rescue StandardError
        { command_success: false, responded: false, rcode: nil, status: 'parse_error' }
      end

      # Sonde explicite et bornée des seuls relais loopback annoncés par scutil.
      # dns-stack-audit est une action CLI opt-in ; aucune sonde au rafraîchissement xbar.
      # Le nom .invalid est réservé et ne dépend d'aucun domaine réel.
      def probe_local_relays(endpoints, runner: nil)
        runner ||= lambda do |host, port, name|
          Infrastructure::CommandExecutor.run(*Infrastructure::NetEndpoint.dig_command(host, port, name), timeout: 2.5)
        end
        Array(endpoints).select { |item| Infrastructure::NetEndpoint.loopback_host?(item[:ip]) }
          .uniq { |item| [item[:ip], item[:port].to_i] }.first(8).map do |endpoint|
          result = runner.call(endpoint[:ip], endpoint[:port].to_i, 'vpn-checker-audit.invalid.')
          probe_result(result).merge(ip: endpoint[:ip], port: endpoint[:port].to_i,
                                     query: 'vpn-checker-audit.invalid.')
        rescue StandardError => e
          { ip: endpoint[:ip], port: endpoint[:port].to_i, query: 'vpn-checker-audit.invalid.',
            command_success: false, responded: false, rcode: nil, status: e.class.name }
        end
      rescue StandardError
        []
      end

      # Pairs distants DNS (port 53) observés sur un socket du PID propriétaire
      # du relais local. Cela identifie un pair socket, pas la transaction servie.
      def upstream_socket_peers(endpoints, lsof_result)
        sockets = if lsof_result.is_a?(Hash) && lsof_result[:success]
                    Infrastructure::PortProcessResolver.parse_lsof_network_sockets(lsof_result[:stdout])
                  else
                    []
                  end
        Array(endpoints).each_with_object([]) do |endpoint, output|
          next unless Infrastructure::NetEndpoint.loopback_host?(endpoint[:ip])
          owner = Array(endpoint[:owners]).map { |item| item[:pid].to_i }
          next if owner.empty?
          sockets.each do |socket|
            next unless owner.include?(socket[:pid].to_i) && socket[:remote_host] && socket[:remote_port].to_i == 53
            output << { relay_ip: endpoint[:ip], relay_port: endpoint[:port],
                        process: socket[:process], pid: socket[:pid],
                        upstream_ip: socket[:remote_host], upstream_port: socket[:remote_port],
                        protocol: socket[:protocol], evidence: :socket_peer_observed }
          end
        end.uniq { |item| [item[:pid], item[:upstream_ip], item[:upstream_port], item[:protocol]] }
      rescue StandardError
        []
      end

      def run!
        ps_result = Infrastructure::CommandExecutor.run('ps', '-axo', 'pid,command', timeout: 1.5)
        dns_result = Infrastructure::CommandExecutor.run('scutil', '--dns', timeout: 1.5)
        # systemextensionsctl peut être absent ou ne pas exposer AdGuard : échec = inconnu.
        ext_result = Infrastructure::CommandExecutor.run('systemextensionsctl', 'list', timeout: 2.0)
        # lsof non-root : attribution opportuniste uniquement, jamais de sudo.
        lsof_result = Infrastructure::CommandExecutor.run('/usr/sbin/lsof', '-nP', '-i', timeout: 1.5)
        # v6.1.9 : contexte indicatif, collectes bornées et en lecture seule.
        nwi_result = Infrastructure::CommandExecutor.run('scutil', '--nwi', timeout: 1.5)
        process_data = ps_result[:success] ? process_observations(ps_result[:stdout]) :
                       { adguard: nil, viscosity: nil, dnscrypt: nil }
        config = dnscrypt_listen_config
        resolver_data = resolver_observations(dns_result[:stdout], lsof_result: lsof_result,
                                               listen_addresses: config[:addresses],
                                               dnscrypt_observed: process_data[:dnscrypt])
        relay_probes = probe_local_relays(resolver_data)
        upstream_peers = upstream_socket_peers(resolver_data, lsof_result)
        {
          tested_at: Time.now.iso8601,
          processes: process_data,
          adguard_system_extension: ext_result[:success] ? extension_observation(ext_result[:stdout]) : :unknown,
          extension_command_available: !!ext_result[:success],
          resolvers: resolver_data,
          resolver_command_available: !!dns_result[:success],
          dns_evidence: { relay_presence: resolver_data.select { |item| Infrastructure::NetEndpoint.loopback_host?(item[:ip]) },
                          relay_tests: relay_probes, upstream_socket_peers: upstream_peers,
                          correlated_paths: [], correlation_status: :not_captured, score_impact: 0 },
          primary_resolver: primary_resolver(dns_result[:stdout]),
          dnscrypt_config: { status: config[:status], listen_addresses: config[:addresses] },
          network_context: nwi_result[:success] ? Infrastructure::NetworkInfo.parse_nwi(nwi_result[:stdout]) : nil,
          local_services: ps_result[:success] ? local_service_observations(ps_result[:stdout]) : {},
          runtime_environment: runtime_environment,
          conclusions: {
            dns_chain: :not_demonstrated,
            adguard_filtering_effective: :not_demonstrated,
            dnscrypt_upstream_encryption: :not_demonstrated
          },
          score_impact: 0
        }
      rescue StandardError
        {
          tested_at: Time.now.iso8601,
          processes: { adguard: nil, viscosity: nil, dnscrypt: nil },
          adguard_system_extension: :unknown,
          extension_command_available: false,
          resolvers: [],
          resolver_command_available: false,
          conclusions: { dns_chain: :not_demonstrated,
                         adguard_filtering_effective: :not_demonstrated,
                         dnscrypt_upstream_encryption: :not_demonstrated },
          score_impact: 0
        }
      end

      def network_context_lines(context)
        get = ->(key) { context.key?(key) ? context[key] : context[key.to_s] }
        return ['-- Contexte réseau (scutil --nwi) : indisponible'] unless context.is_a?(Hash) && get.call(:recognized)

        describe = lambda do |items, none, global|
          list = Array(items)
          if list.empty?
            none ? 'aucun état' : 'non reconnu'
          else
            labels = list.map do |item|
              reach = Array(item[:reach] || item['reach']).join(', ').downcase
              "#{item[:name] || item['name']} (#{reach.empty? ? 'reach inconnue' : reach})"
            end
            global ? "#{labels.join(', ')} • global : #{global.to_s.downcase}" : labels.join(', ')
          end
        end
        interfaces = Array(get.call(:interfaces))
        [
          '-- Contexte réseau (scutil --nwi, indicatif)',
          "--   IPv4 : #{describe.call(get.call(:ipv4), get.call(:ipv4_none), get.call(:ipv4_reach))}",
          "--   IPv6 : #{describe.call(get.call(:ipv6), get.call(:ipv6_none), get.call(:ipv6_reach))}",
          "--   Interfaces actives : #{interfaces.empty? ? 'non listées' : interfaces.join(' ')}",
          '--   Ne prouve ni le chemin réel des paquets ni le verdict VPN'
        ]
      end

      def local_service_lines(services)
        observed = services.select { |_name, value| value == true }.keys.map(&:to_s)
        absent = services.select { |_name, value| value == false }.keys.map(&:to_s)
        lines = ["-- Services locaux observés (ps) : #{observed.empty? ? 'aucun' : observed.join(', ')}"]
        lines << "--   non observés : #{absent.join(', ')}" unless absent.empty?
        lines << '--   un processus présent ne prouve pas qu\'il est utilisé par macOS ou par le tunnel'
        lines
      end

      def runtime_lines(env)
        get = ->(key) { env.key?(key) ? env[key] : env[key.to_s] }
        label = case get.call(:ruby_kind).to_s
                when 'system' then 'Ruby système'
                when 'homebrew' then 'Ruby Homebrew'
                else 'Ruby alternatif'
                end
        [
          "-- Environnement : #{label} #{get.call(:ruby_version)} (#{get.call(:ruby_path)})",
          '--   Outils système (scutil, ifconfig, route, dig, netstat, lsof, ps) appelés par chemin absolu ; PATH enfant : répertoires système d\'abord'
        ]
      end

      def context_lines(data)
        fetch = ->(key) { data.key?(key) ? data[key] : data[key.to_s] }
        lines = []
        primary = fetch.call(:primary_resolver)
        if primary.is_a?(Hash)
          iface = primary[:iface] || primary['iface']
          suffix = iface ? " • #{iface}" : ''
          lines << "-- Résolveur système principal (nameserver[0]) : #{primary[:ip] || primary['ip']}:#{primary[:port] || primary['port']}#{suffix}"
        end
        config = fetch.call(:dnscrypt_config)
        if config.is_a?(Hash)
          status = (config[:status] || config['status']).to_s
          addresses = Array(config[:listen_addresses] || config['listen_addresses'])
          lines << (status == 'ok' ? "-- Config dnscrypt-proxy lue : listen_addresses #{addresses.empty? ? 'vide' : addresses.join(', ')}" : "-- Config dnscrypt-proxy : #{status.empty? ? 'non lue' : status} ; aucune déduction d'attribution")
        end
        lines.concat(network_context_lines(fetch.call(:network_context))) if data.key?(:network_context) || data.key?('network_context')
        services = fetch.call(:local_services)
        lines.concat(local_service_lines(services)) if services.is_a?(Hash) && !services.empty?
        env = fetch.call(:runtime_environment)
        lines.concat(runtime_lines(env)) if env.is_a?(Hash)
        lines
      rescue StandardError
        []
      end

      def menu_lines(data)
        return ['-- Audit DNS multicouche : non disponible'] unless data.is_a?(Hash)
        processes = data[:processes] || data['processes'] || {}
        ext = (data[:adguard_system_extension] || data['adguard_system_extension']).to_s
        ext_label = case ext
                    when 'activated_enabled' then 'AdGuard System Extension : activée + enabled (état déclaré)'
                    when 'not_listed' then 'AdGuard System Extension : non listée (état du filtre non concluable)'
                    when 'listed_state_unknown' then 'AdGuard System Extension : listée, état non reconnu'
                    else 'AdGuard System Extension : non vérifiable'
                    end
        lines = ["-- Audit DNS multicouche : #{data[:tested_at] || data['tested_at'] || 'date inconnue'}",
                 "-- AdGuard processus : #{processes[:adguard] == true || processes['adguard'] == true ? 'observé' : (processes[:adguard] == false || processes['adguard'] == false ? 'non observé' : 'inconnu')}",
                 "-- #{ext_label}"]
        %i[viscosity dnscrypt].each do |key|
          value = processes[key] || processes[key.to_s]
          label = value == true ? 'observé' : (value == false ? 'non observé' : 'inconnu')
          lines << "-- Processus #{key == :dnscrypt ? 'dnscrypt-proxy' : 'Viscosity'} : #{label}"
        end
        resolvers = data[:resolvers] || data['resolvers'] || []
        resolver_available = data.key?(:resolver_command_available) ? data[:resolver_command_available] : data['resolver_command_available']
        if resolver_available == false
          lines << '-- Résolveurs macOS (scutil --dns) : collecte indisponible'
        else
          lines << "-- Résolveurs macOS (scutil --dns) : #{resolvers.length} endpoint(s)"
        end
        resolvers.each do |endpoint|
          ip = endpoint[:ip] || endpoint['ip']
          port = endpoint[:port] || endpoint['port']
          default = endpoint[:default] || endpoint['default']
          domains = endpoint[:domains] || endpoint['domains'] || []
          ifaces = endpoint[:interfaces] || endpoint['interfaces'] || []
          suffix = []
          suffix << 'défaut' if default
          suffix << "domaines scoped #{Array(domains).join(',')}" unless Array(domains).empty?
          suffix << "interfaces scoped #{Array(ifaces).join(',')}" unless Array(ifaces).empty?
          lines << "--   #{ip}:#{port}#{suffix.empty? ? '' : " • #{suffix.join(' • ')}"}"
          owner_status = (endpoint[:owner_status] || endpoint['owner_status']).to_s
          owners = endpoint[:owners] || endpoint['owners'] || []
          if owner_status == 'observed' && !owners.empty?
            owner_labels = owners.map { |owner| "#{owner[:process] || owner['process']} (PID #{owner[:pid] || owner['pid']})" }.uniq
            lines << "--     propriétaire observé : #{owner_labels.join(', ')}"
          elsif owner_status == 'permission_limited'
            lines << '--     propriétaire non attribué : lsof limité par les permissions (sans root)'
          elsif owner_status == 'unavailable'
            lines << '--     propriétaire non vérifiable : lsof indisponible'
          else
            lines << '--     propriétaire non attribué par lsof (absence de résultat ≠ absence de processus)'
          end
          if endpoint[:config_match] || endpoint['config_match']
            inferred = endpoint[:inferred_owner] || endpoint['inferred_owner']
            if inferred
              lines << "--     attribution déduite (listen_addresses de la config + processus #{inferred} observé) : #{inferred} — déduction, socket non prouvé sans privilèges"
            else
              lines << '--     écoute présente dans la config dnscrypt-proxy (listen_addresses) ; processus non observé : aucune attribution'
            end
          end
        end
        evidence = data[:dns_evidence] || data['dns_evidence'] || {}
        relay_tests = evidence[:relay_tests] || evidence['relay_tests'] || []
        upstreams = evidence[:upstream_socket_peers] || evidence['upstream_socket_peers'] || []
        lines << '-- 1) Relais présents : endpoints loopback déclarés par scutil (écoute locale distincte)'
        presence = evidence[:relay_presence] || evidence['relay_presence'] || []
        if presence.empty?
          lines << '--   aucun endpoint loopback déclaré / collecte indisponible'
        else
          presence.each do |item|
            owner_status = (item[:owner_status] || item['owner_status']).to_s
            owners = item[:owners] || item['owners'] || []
            owner_note = if owner_status == 'observed' && !owners.empty?
                           " • socket local attribué : #{owners.map { |owner| owner[:process] || owner['process'] }.uniq.join(', ')}"
                         else
                           " • écoute locale non confirmée (#{owner_status.empty? ? 'inconnue' : owner_status})"
                         end
            lines << "--   #{item[:ip] || item['ip']}:#{item[:port] || item['port']} — endpoint loopback déclaré#{owner_note}"
          end
        end
        lines << '-- 2) Relais testés : sondes dig locales (vpn-checker-audit.invalid.)'
        if relay_tests.empty?
          lines << '--   aucun relais loopback sondé / collecte indisponible'
        else
          relay_tests.each do |item|
            lines << "--   #{item[:ip]}:#{item[:port]} — #{item[:status]}#{item[:responded] ? ' (réponse DNS reçue)' : ' (pas de réponse DNS confirmée)'}"
          end
        end
        lines << '-- 3) Serveurs amont DNS classique : pairs socket distant :53 observés sur PID du relais'
        if upstreams.empty?
          lines << '--   aucun pair DNS :53 attribuable observé (non identifié ; TCP/443 non interprété comme DNS)'
        else
          upstreams.each { |item| lines << "--   #{item[:upstream_ip]}:#{item[:upstream_port]} via #{item[:process]} PID #{item[:pid]} (pair socket observé, transaction non attribuée)" }
        end
        lines << '-- 4) Chemins DNS corrélés : aucune capture transactionnelle effectuée par cet audit'
        lines << '--   non observé ici ; une corrélation exige requête/réponse + ID DNS + interface'
        lines.concat(context_lines(data))
        lines << '-- Chaînage DNS : non démontré'
        lines << '-- Filtrage AdGuard effectif : non démontré par cet audit'
        lines << '-- DNSCrypt amont chiffré : non démontré par cet audit'
        lines << '-- Lecture seule • sonde à la demande • impact score : 0'
        lines
      end
    end

    # Diagnostic externe opt-in (v6.1.9) : bash.ws + log dnscrypt-proxy ; jamais
    # au rafraîchissement xbar ; lecture seule, sans effet verdict/score.
    module DNSDiag
      BASH_WS_HOST = 'bash.ws'.freeze
      PROBE_COUNT = 6
      MAX_HTTP_BYTES = 65_536
      MAX_LOG_BYTES = 32_768
      LOG_TAIL_LINES = 12

      module_function

      def clean(value, limit = 80)
        value.to_s.gsub(/[^[:print:]]/, '')[0, limit]
      end

      def parse_bash_ws_results(json_text)
        entries = JSON.parse(json_text.to_s)
        return { status: :unreadable, dns_servers: [], conclusion: nil } unless entries.is_a?(Array)

        servers = entries.select { |entry| entry.is_a?(Hash) && entry['type'].to_s == 'dns' }.map do |entry|
          { ip: clean(entry['ip']), country: clean(entry['country_name']), asn: clean(entry['asn']) }
        end
        conclusion = entries.find { |entry| entry.is_a?(Hash) && entry['type'].to_s == 'conclusion' }
        { status: :ok, dns_servers: servers, conclusion: conclusion ? clean(conclusion['ip'], 120) : nil }
      rescue StandardError
        { status: :unreadable, dns_servers: [], conclusion: nil }
      end

      def fetch_https(url, open_timeout: 1.5, read_timeout: 2.5)
        uri = nil
        uri = URI.parse(url)
        return nil unless uri.scheme == 'https' && uri.host == BASH_WS_HOST

        Timeout.timeout(open_timeout + read_timeout + 1.0) do
          Net::HTTP.start(uri.host, uri.port, use_ssl: true, open_timeout: open_timeout,
                                              read_timeout: read_timeout) do |http|
            response = http.request(Net::HTTP::Get.new(uri.request_uri))
            body = response.is_a?(Net::HTTPSuccess) ? response.body.to_s : nil
            body && body.bytesize <= MAX_HTTP_BYTES ? body : nil
          end
        end
      rescue Timeout::Error, Errno::ETIMEDOUT => e
        # API vérifiée : Logger.log_timeout(context_name, details = '').
        # On ne journalise que la classe et le chemin, jamais le corps HTTP.
        Logger.log_timeout('DNSDiag.fetch_https',
                           "#{uri ? uri.path : 'URL inconnue'} (#{e.class})")
        nil
      rescue StandardError
        nil
      end

      # Résolutions par le résolveur du système (getaddrinfo, comme les applications),
      # puis lecture du résultat côté bash.ws. Échec = « non vérifié », jamais « sûr ».
      # fetcher/resolver sont injectables pour des tests déterministes sans réseau.
      def run_bash_ws(fetcher: nil, resolver: nil, deadline_seconds: 4.0)
        fetcher ||= method(:fetch_https)
        resolver ||= lambda do |hostname|
          Addrinfo.getaddrinfo(hostname, nil, nil, :STREAM)
        end

        id = fetcher.call("https://#{BASH_WS_HOST}/id").to_s.strip
        unless id.match?(/\A[0-9A-Za-z]{1,64}\z/)
          return { status: :unavailable, reason: 'identifiant bash.ws non obtenu', dns_servers: [] }
        end

        threads = (1..PROBE_COUNT).map do |index|
          hostname = "#{index}.#{id}.#{BASH_WS_HOST}"
          Thread.new do
            begin
              resolver.call(hostname)
              true
            rescue StandardError
              false
            end
          end
        end

        begin
          deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + deadline_seconds.to_f
          threads.each do |thread|
            remaining = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
            break if remaining <= 0
            thread.join(remaining)
          end
          if threads.any?(&:alive?)
            Logger.log_timeout('DNSDiag.run_bash_ws',
                               "#{threads.count(&:alive?)} sonde(s) DNS au-delà de #{deadline_seconds}s")
          end
        ensure
          threads.each { |thread| thread.kill if thread.alive? }
          threads.each { |thread| thread.join(0.05) }
        end

        body = fetcher.call("https://#{BASH_WS_HOST}/dnsleak/test/#{id}?json")
        return { status: :unavailable, reason: 'résultat bash.ws non obtenu', dns_servers: [] } unless body

        parse_bash_ws_results(body)
      rescue StandardError
        { status: :unavailable, reason: 'erreur pendant le test bash.ws', dns_servers: [] }
      end

      def configured_log_file
        path = DNSCryptConfigAudit.locate_config
        return nil unless path && File.readable?(path) && File.size(path) <= DNSCryptConfigAudit::MAX_CONFIG_BYTES

        value = MiniToml.parse(File.read(path))['log_file']
        value.is_a?(String) && !value.empty? ? File.expand_path(value, File.dirname(path)) : nil
      rescue StandardError
        nil
      end

      # Extrait uniquement les déclarations d'anonymisation explicites du journal.
      # Ces événements attestent l'initialisation/la sélection annoncée par le proxy,
      # pas le transport d'une requête utilisateur particulière.
      def parse_anonymization_log(lines)
        routing_relays = []
        server_routes = []

        Array(lines).each do |line|
          text = line.to_s
          if (match = text.match(/Anonymized DNS: routing everything via \[([^\]]+)\]/i))
            routing_relays = match[1].split(/\s+/).reject(&:empty?)
          end
          if (match = text.match(/Anonymizing queries for \[([^\]]+)\] via \[([^\]]+)\]/i))
            server_routes << { server: clean(match[1], 120), relay: clean(match[2], 120) }
          end
        end

        { routing_relays: routing_relays.uniq, server_routes: server_routes.uniq }
      rescue StandardError
        { routing_relays: [], server_routes: [] }
      end

      def tail_log(path, max_bytes: MAX_LOG_BYTES, lines: LOG_TAIL_LINES)
        return { status: :not_configured } if path.to_s.empty?
        return { status: :not_found, path: path } unless File.file?(path)
        return { status: :not_readable, path: path } unless File.readable?(path)

        size = File.size(path)
        raw = File.open(path, 'rb') do |file|
          file.seek([size - max_bytes, 0].max)
          file.read(max_bytes).to_s
        end
        decoded = raw.force_encoding(Encoding::UTF_8).scrub('?')
        tail = decoded.lines.last(lines).map { |line| line.rstrip.gsub(/[[:cntrl:]]/, '')[0, 200] }
        { status: :ok, path: path, size: size, lines: tail }
      rescue StandardError
        { status: :error, path: path }
      end

      def run!
        log = tail_log(configured_log_file)
        {
          tested_at: Time.now.iso8601,
          bash_ws: run_bash_ws,
          dnscrypt_log: log,
          anonymization_log: (log[:status] == :ok ? parse_anonymization_log(log[:lines]) : { routing_relays: [], server_routes: [] }),
          score_impact: 0
        }
      end

      def menu_lines(data)
        return ['-- Diagnostic DNS externe : non disponible'] unless data.is_a?(Hash)

        lines = ["-- Diagnostic DNS externe (opt-in) : #{data[:tested_at] || 'date inconnue'}"]
        ws = data[:bash_ws] || {}
        if ws[:status] == :ok
          servers = Array(ws[:dns_servers])
          lines << "-- bash.ws : #{servers.length} résolveur(s) DNS vu(s) par bash.ws"
          servers.each { |server| lines << "--   #{server[:ip]} • #{server[:country]} • #{server[:asn]}" }
          lines << "-- bash.ws conclusion : #{ws[:conclusion] || 'non fournie'} (donnée externe, non vérifiée localement)"
        else
          lines << "-- bash.ws : non vérifié (#{ws[:reason] || 'résultat illisible'}) ; aucune conclusion"
        end
        anonymization = data[:anonymization_log] || {}
        routing_relays = Array(anonymization[:routing_relays])
        server_routes = Array(anonymization[:server_routes])
        if routing_relays.empty? && server_routes.empty?
          lines << '-- Anonymisation DNSCrypt : aucun événement explicite trouvé dans l’extrait du journal'
        else
          lines << "-- Journal DNSCrypt — route globale annoncée : #{routing_relays.empty? ? 'non trouvée' : routing_relays.join(', ')}"
          server_routes.each do |route|
            lines << "--   Serveur #{route[:server]} -> relais #{route[:relay]} (association journalisée)"
          end
          lines << '-- Portée : journal d’initialisation/sélection ; ne prouve pas le chemin de chaque requête utilisateur'
        end

        log = data[:dnscrypt_log] || {}
        case log[:status]
        when :ok
          lines << "-- Log dnscrypt-proxy (#{log[:path]}) : #{Array(log[:lines]).length} dernière(s) ligne(s)"
          Array(log[:lines]).each { |line| lines << "--   #{line}" }
        when :not_configured
          lines << '-- Log dnscrypt-proxy : log_file non configuré (aucune lecture)'
        when :not_found then lines << "-- Log dnscrypt-proxy : fichier introuvable (#{log[:path]})"
        when :not_readable then lines << "-- Log dnscrypt-proxy : illisible sans privilège (#{log[:path]})"
        else lines << '-- Log dnscrypt-proxy : non lu'
        end
        lines << '-- Lecture seule • opt-in hors rafraîchissement • aucun effet sur le verdict ni le score'
        lines
      end
    end

    class XbarRenderer
      def self.render(context)
        return if context.nil?

        if context.key?(:network_state) && context.key?(:leak_status)
          render_simple(context: context, leak_status: context[:leak_status], firewall_status: context[:firewall_status])
        else
          render_full(context)
        end
      end

      def self.render_simple(context:, leak_status:, firewall_status:)
        network_state = context[:network_state]
        geo = context[:geo_location] || {}
        leak_status = {} unless leak_status.is_a?(Hash)
        leak = leak_status[:leak]

        if network_state == Enums::ProtectionState[:PROTECTED] && leak == false
          puts "🔒 VPN | color=green"
        elsif leak == true || network_state == Enums::ProtectionState[:EXPOSED]
          puts "🚨 ALERTE | color=red"
        else
          puts "⚪ VPN — protection non vérifiée | color=gray"
        end

        puts "---"
        puts "État Réseau : #{network_state.to_s.upcase}"
        puts "Empreinte   : #{context[:fingerprint]}"
        puts "Pare-feu PF : #{firewall_label(firewall_status)}"

        if leak == true
          puts "---"
          puts "⚠️ Fuites Détectées | color=orange"
          puts "Détails: #{leak_status[:message]}"
        elsif leak.nil?
          puts "---"
          puts "⚪ État des fuites : non vérifiable"
          puts "Détails: #{leak_status[:message]}" if leak_status[:message]
        end

        puts "---"
        puts "IP Publique : #{geo[:ip] || 'N/A'}"
        puts "Pays        : #{geo[:country] || 'Inconnu'}"
      end

      # Libellé xbar VPN Bypass (décisions h/i/k) : 🟢 seulement si routes
      # actives + enforcing confirmé + helper prêt + format vérifié, sinon 🟡.
      # Méthode pure, tout vient de vpnb_status.
      def self.vpnb_bypass_label(vpnb_status)

        case vpnb_status[:state]
        when :detected
          # Libellé court : infos utiles au coup d'œil ; le reste en sous-menu.
          # Chaînes imposées par les tests conservées (« (OpenVPN) », « helper
          # non prêt », note vpn-only). Mode « bypass » masqué, autres affichés.
          details = []
          details << 'format non vérifié (schemaVersion inconnu)' if vpnb_status[:format_unverified]
          # v5.9.8 : « bypass » (mode par défaut) n'apporte rien au coup d'œil ;
          # tout autre mode (ex. vpn-only) reste affiché.
          details << vpnb_status[:mode] if vpnb_status[:mode] && vpnb_status[:mode] != 'bypass'
          # vpn-only : sémantique inversée, sites listés bloqués hors tunnel.
          # Note d'affichage seule, sans impact verdict/score.
          details << 'vpn-only : sites listés bloqués hors tunnel (annoncé)' if vpnb_status[:mode] == 'vpn-only'
          details << vpnb_status[:active_profile] if vpnb_status[:active_profile]
          if vpnb_status[:vpn_interface] && vpnb_status[:vpn_type]
            details << "#{vpnb_status[:vpn_interface]} (#{vpnb_status[:vpn_type]})"
          elsif vpnb_status[:vpn_interface]
            details << vpnb_status[:vpn_interface]
          end
          details << (vpnb_status[:vpn_connected] == 'true' ? 'connecté' : 'non connecté') if vpnb_status[:vpn_connected]
          routes = vpnb_status[:active_route_count] || vpnb_status[:route_count]
          details << "#{routes} route#{routes.to_i > 1 ? 's' : ''}" if routes
          details << (vpnb_status[:enforcing] == 'true' ? 'enforcement actif' : 'enforcement non confirmé')
          details << 'helper non prêt' if vpnb_status[:helper_ready] == 'false'
          details << "⚠️ kill-switch VPN (#{vpnb_status[:kill_switch].join(', ')}) : routes sans effet (annoncé)" if vpnb_status[:kill_switch]
          details << 'routing en pause (annoncé)' if vpnb_status[:paused] == 'true'
          active = vpnb_status[:active_route_count]
          # runtime.killSwitch / paused (PR #189/#203) : absentes du JSON 6.0.12
          # (8 clés vérifiées). Silence tant qu'elles sont absentes, aucune clé
          # inventée, codé-silencieux comme firewall: ; items 15/16 [À SUIVRE].
          confirmed = active.is_a?(Integer) && active.positive? &&
                      vpnb_status[:enforcing] == 'true' &&
                      vpnb_status[:helper_ready] != 'false' &&
                      !vpnb_status[:format_unverified] &&
                      !vpnb_status[:kill_switch] &&
                      vpnb_status[:paused] != 'true'
          # v5.9.8 : le préfixe « VPN Bypass » est déjà porté par la ligne « VPN Bypass.app: ».
          "#{confirmed ? '🟢' : '🟡'} #{details.join(' • ')}"


        when :no_exceptions
          '🟡 CLI détectée • aucune exception confirmée via vpnb status'
        when :not_detected
          '⚪ non détecté (CLI absente)'
        else
          # Libellé précis sur l'échec (décision i) ; couleur 🟡 dans tous les cas.
          error_note = if vpnb_status[:error_code]
                         " (erreur : #{vpnb_status[:error_code]})"
                       elsif vpnb_status[:timed_out]
                         " (délai plugin #{VPNChecker::Config::TIMEOUT_SLOW.to_s.tr('.', ',')} s dépassé)"
                       else
                         ''
                       end
          if vpnb_status[:status_error] == :command_failed
            "🟡 status vpnb sans réponse#{error_note}"
          elsif vpnb_status[:error_code]
            "🟡 status vpnb sans réponse#{error_note}"
          elsif vpnb_status[:parse_error]
            '🟡 status vpnb illisible / format inconnu'
          else
            '🟡 status vpnb indisponible'
          end
        end
      end

      # Recoupement affiché : vpnConnected (vpnb) vs détection locale.
      # Divergence = information, jamais une fuite ni un verdict (g/i). Méthode pure.
      def self.vpn_announced_divergence(vpnb_status, vpn_local_active)
        return nil unless vpnb_status.is_a?(Hash) && vpnb_status[:state] == :detected
        announced = vpnb_status[:vpn_connected]
        return nil if announced.nil?
        announced_active = announced == 'true'
        local_active = vpn_local_active == true
        return nil if announced_active == local_active
        "⚠️ Divergence VPN : vpnb annonce #{announced_active ? 'VPN connecté' : 'VPN non connecté'}, détection locale #{local_active ? 'active' : 'inactive'} (à vérifier ; verdict et score inchangés)"
      end

      # Comparaison pure : divergence informative, jamais une fuite.
      def self.vpn_interface_divergence(vpnb_status, local_tunnel_type)
        return nil unless vpnb_status.is_a?(Hash) && vpnb_status[:state] == :detected
        local_iface = local_tunnel_type.to_s[/\b(?:utun|tun|tap|wg|ppp)\d+\b/i]
        announced_iface = vpnb_status[:vpn_interface].to_s
        return nil if local_iface.to_s.empty? || announced_iface.empty? || local_iface == announced_iface
        "Interfaces divergentes : local #{local_iface} / VPN Bypass #{announced_iface} ; à vérifier"
      end

      # v5.9.8 : divergence d'interface par RÔLE — interface annoncée présente
      # parmi les VPN locales = deux tunnels (note ℹ️) ; sinon ⚠️ « à vérifier ».
      # Retour : nil | [:info, texte] | [:warn, texte]. Sans incidence verdict/score.
      def self.vpn_interface_note(vpnb_status, vpn)
        vpn = {} unless vpn.is_a?(Hash)
        base = vpn_interface_divergence(vpnb_status, vpn[:tunnel_type])
        return nil unless base

        announced = vpnb_status[:vpn_interface].to_s
        local = Array(vpn[:interfaces]).map(&:to_s)
        if !announced.empty? && local.include?(announced)
          local_iface = vpn[:tunnel_type].to_s[/\b(?:utun|tun|tap|wg|ppp)\d+\b/i]
          [:info, "Deux tunnels distincts : local #{local_iface} / VPN Bypass #{announced} (tous deux observés)"]
        else
          [:warn, base]
        end
      end

      def self.render_full(context)
        ips = context[:ips] || {}
        geo = context[:geo] || {}
        vpn = context[:vpn] || {}
        ks = context[:ks] || {}
        dns_leak = context[:dns_leak] || {}
        webrtc_leak = context[:webrtc_leak] || {}
        ipv6 = context[:ipv6] || {}
        tor = context[:tor] || {}
        apple_relay = context[:apple_relay] || {}
        provider = context[:provider] || {}
        split_tunnel = context[:split_tunnel] || {}
        perf = context[:perf] || {}
        firewall_status = context[:firewall_status]

        country_code = (geo[:country_code] || 'XX').upcase
        country_name = geo[:country] || 'N/D'
        org = geo[:org] || provider[:provider] || 'N/D'
        ip_v4 = ips[:v4] || 'N/D'

        is_denied   = Config::DENY_COUNTRIES.include?(country_code)
        is_allowed  = Config::ALLOWED_COUNTRIES.include?(country_code)
        vpn_active  = vpn[:active] == true

        # Le bandeau n'est vert/sécurisé que si le VPN est actif ET le pays autorisé
        is_secure_vpn = vpn_active && is_allowed

        # IP et pays doivent avoir été mesurés à cet instant ; sinon ni vert, ni drapeau.
        ip_known = VPNChecker.valid_ip?(ips[:v4]) && country_code != 'XX'
        flag_emoji, header_color = header_style(
          is_denied: is_denied, is_allowed: is_allowed, vpn_active: vpn_active,
          country_code: country_code, ip_known: ip_known
        )

        country_status_label = if is_denied
                                 '🚨 [DANGER / DENY]'
                               elsif !ip_known
                                 '⚪ [NON VÉRIFIÉ]'
                               elsif is_allowed
                                 '✅ [SÉCURISÉ / ALLOWED]'
                               else
                                 '⚠️ [HORS LISTE AUTORISÉE]'
                               end

        # Aucun état n'est écrit sans mesure valide (sinon fausses alertes et perte du dernier état connu).
        VPNChecker::FlagTracer.trace_and_log(flag_emoji, header_color, ip_v4, country_name, org) if ip_known

        puts "#{flag_emoji} | color=#{header_color} dropdown=true"
        puts "---"
        puts "VPN Checker v#{APP_VERSION} • contrôle #{Time.now.strftime('%H:%M:%S')} | font=Menlo"
        puts "---"
        puts '-- ℹ️ Connectivité externe non vérifiée ; contrôles distants différés, observations locales conservées' if context[:connectivity_unverified]

        puts "🌐 IDENTITÉ RÉSEAU (#{ip_v4})"
        puts "-- ⚠️ IP publique non vérifiée à cet instant ; aucune valeur mémorisée n'est affichée" unless ip_known
        rdns_info = VPNChecker::Helpers.reverse_dns_status(context[:ptr], org, ip_v4, vpn_active: vpn[:active])

        if rdns_info[:alert] && context[:ptr]
          puts "PTR Alerte: (#{sanitize_xbar(context[:ptr])}) (#{sanitize_xbar(org)}) 🚨[PTR Incohérent]"
        end

        puts "Infrastructure: ☁️ #{infrastructure_label(provider[:type])} (#{sanitize_xbar(geo[:asn])})"
        puts "---"
        puts "📍 LOCALISATION"
        puts "Pays: #{EmojiHelper.country_code_to_emoji(country_code)} #{sanitize_xbar(country_name)} (#{sanitize_xbar(geo[:region])}) #{country_status_label}"
        coords = if geo[:latitude] && geo[:longitude]
                    "#{geo[:latitude]}, #{geo[:longitude]}"
                  else
                    'N/D'
                  end
        puts "Coordonnées: #{coords}"
        puts "Fuseau horaire: #{geo[:timezone] ? sanitize_xbar(geo[:timezone]) : 'N/D'}"

        puts "---"
        score_display = score_display_label(context[:sec_score], context[:score_coverage])
        puts "🔒 SÉCURITÉ RÉSEAU • Score: #{score_display}"
        # v5.9.8 : ce qui manque pour une couverture complète, en sous-menu.
        note = coverage_note_line(context[:score_coverage], Intelligence::SecurityScore.unverified_check_names(context))
        puts note if note
        puts "VPN: #{vpn[:active] ? "🟢 Actif (#{vpn[:tunnel_type]})" : '🔴 Inactif'}"
        puts "Kill Switch: #{ks_title(ks, firewall_status)}"
        ks_menu_lines(ks, firewall_status, context[:firewall], DEBUG_MODE).each { |line| puts line }
        app_firewall = context[:app_firewall]
        if app_firewall.is_a?(Hash)
          puts "Pare-feu applicatif: #{summary_clip(sanitize_xbar(app_firewall[:message]))}"
          detail_menu_lines(app_firewall).each { |line| puts line }
        end
        puts "Split Tunnel: #{summary_clip(sanitize_xbar(split_tunnel[:message]))}"
        split_menu_lines(split_tunnel, 120, true).each { |line| puts line }
        # État VPN Bypass séparé : jamais le verdict Split Tunnel (routes observées).
        vpnb_status = context[:vpnb_status].is_a?(Hash) ? context[:vpnb_status] : Infrastructure::VPNBypassSource.status
        vpnb_message = vpnb_bypass_label(vpnb_status)
        puts "VPN Bypass.app: #{vpnb_message}"
        # Sous-menu (v5.9.6) : diagnostic détaillé si état exploitable ; sinon 🟡 suffit.
        if vpnb_status[:state] == :detected
          sub = []
          sub << "app #{vpnb_status[:app_version]}" if vpnb_status[:app_version]
          sub << "helper : #{vpnb_status[:helper_state]}" if vpnb_status[:helper_state]
          if vpnb_status[:route_count] || vpnb_status[:active_route_count]
            sub << "#{vpnb_status[:route_count] || '?'}/#{vpnb_status[:active_route_count] || '?'} annoncées/actives"
          end
          puts "-- #{sub.join(' • ')}" unless sub.empty?
          puts "-- ℹ️ moteur : #{sanitize_xbar(vpnb_status[:engine_state])} • information, sans effet sur le score" if vpnb_status[:engine_state]
          puts "-- pare-feu: #{vpnb_status[:firewall_state]}" if vpnb_status[:firewall_state]
        end

        # Recoupement VPN annoncé/local : divergence information, jamais un verdict.
        vpn_div = vpn_announced_divergence(vpnb_status, vpn[:active] == true)
        puts "-- ⚠️ #{sanitize_xbar(vpn_div.sub('⚠️ ', ''))}" if vpn_div
        iface_note = vpn_interface_note(vpnb_status, vpn)
        if iface_note
          puts "-- #{iface_note[0] == :info ? 'ℹ️' : '⚠️'} #{sanitize_xbar(iface_note[1])}"
        end

        # Écarts (v5.8.1) : trois sources comparées (annoncées, actives, observées).
        # Un écart appelle une vérification, jamais une conclusion de fuite.
        vpnb_active = vpnb_status[:active_route_count]
        if vpnb_active.is_a?(Integer) && vpnb_status[:route_count].is_a?(Integer) && vpnb_status[:route_count] != vpnb_active
          puts "-- ⚠️ Écart CLI : #{vpnb_status[:route_count]} route(s) annoncée(s) / #{vpnb_active} active(s)"
        end
        # v5.9.8 : l'écart routes annoncées / corrélées n'est plus répété ici ;
        # il est exposé une seule fois, dans le bloc Split Tunnel (titre + détail).

        # Recoupement pare-feu (v5.8.5, décision g) : affichage seul, sans verdict ni score.
        pf_cross = Infrastructure::VPNBypassSource.pf_cross_check(vpnb_status, context[:firewall])
        puts "-- #{sanitize_xbar(pf_cross)}" if pf_cross

        # Enforcement annoncé (décision g) : visible, n'ajuste jamais le score.
        if vpnb_status[:state] == :detected && vpnb_status[:enforcing] == 'true'
          puts "-- ℹ️ enforcement : information contextuelle, sans effet sur le score"
        end

        # Actions xbar via CLI, sans élévation ; jamais de verdict modifié.
        vpnb_cli = Infrastructure::VPNBypassSource.resolve_cli&.first
        if vpnb_cli
          puts "-- 🚀 Activer VPN Bypass | bash=\"#{vpnb_cli}\" param1=\"on\" refresh=true terminal=false"
          puts "-- ⏹️ Désactiver VPN Bypass | bash=\"#{vpnb_cli}\" param1=\"off\" refresh=true terminal=false"
          puts "-- ⏸️ Mettre VPN Bypass en pause | bash=\"#{vpnb_cli}\" param1=\"pause\" refresh=true terminal=false"
          puts "-- 🔄 Recharger les routes VPN Bypass | bash=\"#{vpnb_cli}\" param1=\"reload\" refresh=true terminal=false"
          # `vpnb why` à la demande (décision m) : un domaine à la fois, terminal
          # ouvert ; jamais au rafraîchissement automatique.
          if vpnb_status[:state] == :detected
            puts "-- 🔍 Vérifier un site de confiance (vpnb why)"
            VPNChecker::TRUSTED_WHITELIST.each do |domain|
              puts "---- vpnb why #{domain} | bash=\"#{vpnb_cli}\" param1=\"why\" param2=\"#{domain}\" refresh=true terminal=true"
            end
            puts "-- 🔬 Analyse croisée des sites de confiance (why --json, lecture seule) | bash=\"/usr/bin/ruby\" param1=#{VPNChecker.action_script_path.dump} param2=\"why-check\" refresh=false terminal=true"
          end
        end

        puts "Tor: #{sanitize_xbar(tor[:message])}" if tor[:active]
        puts "DNS: #{summary_clip(sanitize_xbar(dns_leak[:message]), 110)}"
        Renderers::ManualDNSProbe.menu_lines(Renderers::ManualDNSProbe.latest).each { |line| puts line }
        
        # Chemin sans espace (alias ~/.xbar-plugins) : un paramètre xbar avec
        # espace casse terminal=true.
        script_path = VPNChecker.action_script_path

        puts "-- 🧪 Tester les relais DNS | bash=\"/usr/bin/ruby\" param1=#{script_path.dump} param2=\"dns-probe\" refresh=true terminal=false"
        puts "-- 🔎 Auditer DNSCrypt (lecture seule) | bash=\"/usr/bin/ruby\" param1=#{script_path.dump} param2=\"dnscrypt-audit\" refresh=true terminal=true"
        puts "-- 🚧 Tester le blocage DNSCrypt (lecture seule) | bash=\"/usr/bin/ruby\" param1=#{script_path.dump} param2=\"dnscrypt-block-probe\" refresh=true terminal=true"
        puts "-- 🧭 Auditer les couches DNS (lecture seule) | bash=\"/usr/bin/ruby\" param1=#{script_path.dump} param2=\"dns-stack-audit\" refresh=true terminal=true"
        puts "-- 🌐 Diagnostic DNS externe bash.ws + log (opt-in) | bash=\"/usr/bin/ruby\" param1=#{script_path.dump} param2=\"dns-diag\" refresh=false terminal=true"
        Renderers::DNSCryptBlockProbe.menu_lines(Renderers::DNSCryptBlockProbe.latest).each { |line| puts line }
        dns_menu_lines(dns_leak, context[:dns_servers]).each { |line| puts line }
        puts "Fuite IPv6: #{sanitize_xbar(ipv6[:message])}"
        puts "Fuite WebRTC: #{sanitize_xbar(webrtc_leak[:message])} | href=https://browserleaks.com/webrtc"
        puts "DNS Chiffré: #{dns_encrypted_label(context[:dns_encrypted], dns_leak)}"
        dns_encrypted_menu_lines(context[:dns_encrypted], dns_leak).each { |line| puts line }
        puts "---"
        puts "⚡ PERFORMANCES"
        latency = perf[:latency] ? sanitize_xbar(perf[:latency]) : 'N/D'
        jitter = perf[:jitter] ? sanitize_xbar(perf[:jitter]) : 'N/D'
        puts "Latence: #{latency} • Jitter: #{jitter}"
        puts "---"

        puts "🚪 PORTS TCP ÉCOUTÉS (SÉCURITÉ)"
        app_firewall_line = app_firewall_ports_line(context[:app_firewall])
        puts app_firewall_line if app_firewall_line
        open_ports = context[:open_ports].to_a
        ports_status = context[:open_ports_status]
        if open_ports.empty? && ports_status.is_a?(Hash) && %i[unknown error].include?(ports_status[:state])
          puts "-- ⚪ Non vérifiable : la collecte des ports n'a pas abouti (liste vide ≠ aucun port)"
        elsif open_ports.empty?
          puts "-- Aucun port TCP non standard détecté"
        else
          port_menu_lines(open_ports).each { |line| puts line }
        end
        puts "---"

        script_path = VPNChecker.action_script_path
        puts "⚡ ACTIONS RAPIDES"
        puts "-- 🔄 Rafraîchir les contrôles | refresh=true"
        # Utilisation de parametres séparés pour xbar (param1, param2) au lieu d'une ligne bash interpolée risquée
        puts "-- 🧹 Purger le cache local | bash=\"/usr/bin/ruby\" param1=#{script_path.dump} param2=\"purge\" refresh=true terminal=false"
        puts "-- 🛡️ Activer le Firewall PF | bash=\"/usr/bin/osascript\" param1=\"-e\" param2='do shell script \"pfctl -e\" with administrator privileges' refresh=true terminal=false"

        if SHOW_FINGERPRINT
          fingerprint = context[:fingerprint].to_s
          short_fp = fingerprint[0, 6]
          puts "---"
          puts "Empreinte: #{short_fp}… | color=#888888"
        end
      end


      # Trois états : un type inconnu n'est jamais présenté comme « Résidentiel ».
      def self.infrastructure_label(type)
        case type
        when Enums::InfrastructureType[:HOSTING], Enums::InfrastructureType[:DATACENTER], Enums::InfrastructureType[:VPN_NODE]
          'Cloud / VPN'
        when Enums::InfrastructureType[:RESIDENTIAL]
          'Résidentiel'
        else
          'Indéterminé'
        end
      end

      # v5.9.9 : services macOS courants à l'écoute sur toutes les interfaces.
      # Heuristique par NOM de processus : un signal, jamais un verdict.
      SYSTEM_LISTENERS = %w[rapportd kdc launchd sharingd controlcenter].freeze
      EXPECTED_APP_LISTENERS = [].freeze
      PORT_HINTS = { 88 => 'Kerberos', 445 => 'SMB' }.freeze

      # Qualification opérationnelle, jamais un verdict d'accessibilité réseau.
      # :expected = service système courant ou application explicitement reconnue ;
      # :inspect = wildcard détenu par une application/autre processus ;
      # :unknown = propriétaire/portée insuffisamment attribués.
      def self.port_operational_classification(entry)
        return :unknown unless entry.is_a?(Hash)
        return :expected if %i[loopback interface].include?(entry[:bind])
        return :unknown unless entry[:bind] == :all

        owners = Array(entry[:owners])
        names = owners.map { |owner| owner[:process].to_s.downcase.gsub(/[^a-z0-9]/, '') }.reject(&:empty?)
        names = [entry[:process].to_s.downcase.gsub(/[^a-z0-9]/, '')] if names.empty? && entry[:process]
        return :unknown if names.empty? || names.any? { |name| name.empty? || name == 'unidentified' }
        return :expected if names.all? { |name| SYSTEM_LISTENERS.map { |item| item.gsub(/[^a-z0-9]/, '') }.include?(name) || EXPECTED_APP_LISTENERS.map { |item| item.gsub(/[^a-z0-9]/, '') }.include?(name) }
        :inspect
      end

      # Compatibilité des appels/tests historiques.
      def self.port_exposure_class(entry)
        return :loopback if entry.is_a?(Hash) && entry[:bind] == :loopback
        return :interface if entry.is_a?(Hash) && entry[:bind] == :interface
        case port_operational_classification(entry)
        when :expected then :system
        when :inspect then :app
        else :unknown
        end
      end

      # Lignes du sous-menu des ports : exposés d'abord (ordre stable sinon),
      # synthèse ⚠️ si au moins un port applicatif est exposé.
      def self.port_menu_lines(open_ports)
        entries = open_ports.to_a.select { |entry| entry.is_a?(Hash) }
        ordered = entries.each_with_index.sort_by { |entry, index| [entry[:bind] == :all ? 0 : 1, index] }.map(&:first)
        lines = []
        exposed_apps = ordered.count { |entry| port_operational_classification(entry) == :inspect }
        lines << "-- ⚠️ #{exposed_apps} port(s) applicatif(s) écoute(s) wildcard à examiner (joignabilité non testée)" if exposed_apps.positive?
        ordered.each do |entry|
          details = []
          scope = port_scope_label(entry[:bind])
          details << scope unless scope.empty?
          owners = Array(entry[:owners])
          if owners.size > 1
            labels = owners.map do |owner|
              process = owner[:process].to_s.strip
              process = 'propriétaire non identifié' if process.empty? || process == 'unidentified'
              scope_detail = case owner[:bind_detail]
                             when :wildcard_ipv4 then 'wildcard IPv4'
                             when :wildcard_ipv6 then 'wildcard IPv6'
                             when :loopback_ipv4 then 'loopback IPv4'
                             when :loopback_ipv6 then 'loopback IPv6'
                             else 'interface précise'
                             end
              "#{process}(pid #{owner[:pid]}, #{owner[:family]}, #{scope_detail}, #{owner[:address]})"
            end.uniq
            details << "propriétaires multiples : #{sanitize_xbar(labels.join(' / '))}"
          elsif owners.size == 1
            owner = owners.first
            process = owner[:process].to_s.strip
            if process.empty? || process == 'unidentified'
              pid = owner[:pid] ? " (pid #{owner[:pid]})" : ''
              details << "propriétaire non identifié#{pid}"
            else
              details << sanitize_xbar(process)
            end
            family_scope = case owner[:bind_detail]
                           when :wildcard_ipv4 then 'IPv4 wildcard'
                           when :wildcard_ipv6 then 'IPv6 wildcard'
                           when :loopback_ipv4 then 'IPv4 loopback'
                           when :loopback_ipv6 then 'IPv6 loopback'
                           when :interface then 'interface précise'
                           end
            details << family_scope if family_scope
          elsif entry[:process] && !entry[:process].to_s.strip.empty? && entry[:process].to_s != 'unidentified'
            details << sanitize_xbar(entry[:process])
          elsif entry[:bind] == :all
            details << 'propriétaire non identifié'
          end
          hint = PORT_HINTS[entry[:port]]
          details << hint if hint
          classification = port_operational_classification(entry)
          marker = { inspect: '⚠️ ', expected: 'ℹ️ ', unknown: '⚪ ' }.fetch(classification, '⚪ ')
          details << { inspect: 'à examiner', expected: 'service attendu / portée observée', unknown: 'qualification inconnue' }.fetch(classification)
          suffix = details.empty? ? '' : " • #{details.join(' • ')}"
          lines << "-- #{marker}Port #{entry[:port]}#{suffix} (#{sanitize_xbar(entry[:command])})"
        end
        lines
      end

      def self.port_scope_label(bind)
        case bind
        when :all then '🌐 toutes interfaces'
        when :loopback then '🔒 local uniquement'
        when :interface then '📡 interface précise'
        else ''
        end
      end

      DNS_STATUS_LABELS = {
        secure_path_observed: 'via le tunnel',
        non_tunnel_path_observed: 'HORS TUNNEL',
        local_resolver_observed: 'relais local (amont non vérifié)',
        unknown: 'non vérifiable'
      }.freeze

      # Coupe proprement : une phrase tronquée se termine toujours par « … ».
      def self.clip(text, max)
        value = text.to_s
        return value unless value.length > max

        window = value[0, max - 1]
        # v6.3.5 : coupe sur une frontière de mot si elle se trouve dans le dernier
        # tiers de la fenêtre ; sinon coupure franche (texte sans espaces).
        next_char = value[max - 1]
        unless next_char.nil? || next_char == ' '
          cut = window.rindex(' ')
          window = window[0, cut] if cut && cut >= (max * 2) / 3
        end
        "#{window.rstrip.sub(/[,;:(•-]+\z/, '').rstrip}…"
      end

      # Résumé d'une ligne principale : conserve le début ET la fin du statut pour
      # éviter de masquer une qualification importante (ex. « non vérifiable »).
      # Les détails complets restent dans les sous-menus existants.
      def self.summary_clip(text, max = 68)
        value = text.to_s
        return value if value.length <= max

        # v6.2.9 : mêmes principes (début ET fin), mais coupures sur des
        # frontières de mots ; séparateur « … » entouré d'espaces. Longueur <= max.
        head_size = max - 30
        tail_size = 27
        head = value[0, head_size].to_s
        if value[head_size] && value[head_size] != ' ' && (cut = head.rindex(' '))
          head = head[0, cut]
        end
        tail = value[-tail_size, tail_size].to_s
        if value[-tail_size - 1] && value[-tail_size - 1] != ' ' && (cut = tail.index(' '))
          tail = tail[cut, tail.length]
        end
        "#{head.rstrip} … #{tail.strip}"
      end

      # Retire les pictogrammes de tête (ex. « 🔐 ») : ils laissent croire à une preuve.
      def self.strip_leading_symbols(text)
        text.to_s.sub(/\A[^\p{Alnum}]+/, '')
      end

      # Retour au mot pour les phrases longues : macOS tronque visuellement les
      # items de menu trop longs ; plusieurs lignes complètes restent lisibles.
      # La première ligne reçoit le préfixe « ℹ️ » chez l'appelant.
      def self.wrap_reason_lines(reason, max = 90)
        words = sanitize_xbar(reason.to_s).split(/\s+/).reject(&:empty?)
        return [] if words.empty?
        lines = [words.shift]
        words.each do |word|
          if (lines.last.length + 1 + word.length) <= max
            lines.last << ' ' << word
          else
            lines << word.dup
          end
        end
        lines
      end
      
      def self.dns_server_label(ip, port = nil, process = nil, listener = nil)
        host = port && port != 53 ? "#{ip}:#{port}" : ip.to_s
        name = if process
                 "processus #{process}"
               elsif listener == :no_listener
                 'aucune écoute TCP : proxy système possible'
               elsif listener == :unidentified
                 'écoute TCP, processus non identifié'
               elsif port.nil? || port == 53
                 table_name = DNS_PROVIDERS[ip.to_s]
                 table_name = DNS_PROVIDERS[ip.to_s]
                 if table_name
                   strip_leading_symbols(table_name)
                 else
                   private_fallback_dns_name(ip)
                 end
               end
        name ? "#{host} (#{name})" : host
      end

      # Filet de sécurité (v5.8.8) : RFC1918 absente de DNS_PROVIDERS -> étiquette
      # sans deviner le propriétaire (Proton 10.2.0.1/10.96.0.1/10.124.0.1,
      # liste NON exhaustive, ou box locale) ; IP publique inconnue -> libellé
      # nu. Le verdict des détecteurs ne dépend jamais du nom.
      def self.private_fallback_dns_name(ip)
        addr = begin
          IPAddr.new(ip.to_s)
        rescue IPAddr::InvalidAddressError, ArgumentError
          nil
        end
        return nil unless addr && (addr.private? || addr.link_local?) && !addr.loopback?
        'relais DNS interne (réseau privé)'
      end

      def self.public_dns_ip?(ip)
        address = IPAddr.new(ip.to_s)
        !(address.loopback? || address.private? || address.link_local?)
      rescue StandardError
        false
      end

      def self.loopback_dns_ip?(ip)
        IPAddr.new(ip.to_s).loopback?
      rescue StandardError
        false
      end

      # Lignes de sous-menu xbar assainies ; opts : :reason et :evidence (défaut true).
      def self.detail_menu_lines(result, limit = 12, opts = {})
        return [] unless result.is_a?(Hash)

        lines = []
        reason = result[:reason].to_s.strip
                if opts.fetch(:reason, true) && !reason.empty?
          wrap_reason_lines(reason).each_with_index do |part, index|
            lines << (index.zero? ? "-- ℹ️ #{part}" : "-- #{part}")
          end
        end
        return lines unless opts.fetch(:evidence, true)
        return lines if result[:timed_out]

        detail = result[:evidence_detail]
        dns_style = detail.is_a?(Array) && !detail.empty? &&
                    detail.all? { |item| item.is_a?(Hash) && item.key?(:ip) && item.key?(:status) }
        evidence = if dns_style
                     detail.map do |item|
                       origin = item[:origin].to_s.empty? ? '' : " • #{item[:origin]}"
                       "#{dns_server_label(item[:ip], item[:port], item[:process], item[:listener])} via #{item[:interface] || '?'} : #{DNS_STATUS_LABELS.fetch(item[:status], item[:status].to_s)}#{origin}"
                     end
                   else
                     Array(result[:evidence]).map(&:to_s)
                   end
        evidence = evidence.map(&:strip).reject(&:empty?)

        evidence.first(limit).each { |item| lines << "-- #{sanitize_xbar(clip(item, 200))}" }
        lines << "-- … +#{evidence.size - limit} autre(s)" if evidence.size > limit
        lines
      end

      # Sous-menu « Fuite DNS » : une ligne par endpoint si preuves ; sinon
      # liste des serveurs configurés, jamais perdue. Alerte « mixte » :
      # résolveurs par défaut seulement.
      def self.dns_menu_lines(dns_leak, fallback_servers = [])
        detail = dns_leak.is_a?(Hash) ? dns_leak[:evidence_detail] : nil
        dns_style = detail.is_a?(Array) && !detail.empty? &&
                    detail.all? { |item| item.is_a?(Hash) && item.key?(:ip) && item.key?(:status) }
        general_public = []
        has_general_local = false

        if dns_style
          lines = detail_menu_lines(dns_leak, 12, reason: false)
          general = detail.select { |item| item.fetch(:default_resolver, true) }
          general_public = general.select { |item| public_dns_ip?(item[:ip]) }
          has_general_local = general.any? { |item| loopback_dns_ip?(item[:ip]) }
        else
          lines = []
          if dns_leak.is_a?(Hash) && dns_leak[:timed_out]
            lines << '-- ℹ️ Preuves DNS non collectées (délai dépassé) ; serveurs configurés :'
          end
          configured = Array(fallback_servers).map { |entry| "-- #{sanitize_xbar(strip_leading_symbols(entry))}" }
          configured = ['-- Aucun serveur DNS détecté'] if configured.empty?
          lines.concat(configured)
        end

        if dns_style
          detail.each do |item|
            next unless item.is_a?(Hash) && item[:socket_status] == :observed
            pid_text = item[:pid] ? "PID #{item[:pid]}" : 'PID non déterminé'
            lines << "-- ℹ️ Socket du relais #{item[:ip]}:#{item[:port]} : #{sanitize_xbar(item[:process])} (#{pid_text}) ; sockets distants du même PID :"
            upstream = Array(item[:upstream_sockets])
            if upstream.empty?
              lines << '--   aucun socket distant attribué observé (ce relevé ne prouve pas l’absence de flux)'
            else
              upstream.first(8).each do |socket|
                lines << "--   #{socket[:protocol]} #{socket[:family]} #{socket[:local_host]}:#{socket[:local_port]} → #{socket[:remote_host]}:#{socket[:remote_port]} (protocole applicatif non déterminé)"
              end
            end
          end
        end

        if has_general_local && !general_public.empty?
          secure_public = general_public.count { |item| item[:status] == :secure_path_observed }
          scope = secure_public == general_public.size ? 'tous joints par le tunnel' : "dont #{secure_public} joint(s) par le tunnel"
          lines << "-- ⚠️ Configuration DNS mixte : résolveur local + #{general_public.size} résolveur(s) public(s), #{scope} ; en cas de repli, ces requêtes partent sans chiffrement DNS"
        end
        lines
      end

      # Niveaux du DNS chiffré (v5.9.8) : `present` ⚪ (usage non prouvé) ;
      # `probable` 🟡 si TOUS les résolveurs par défaut loopback = dnscrypt ;
      # amont chiffré jamais « prouvé » ici. 🔐 réservé au futur `proven`.
      def self.dns_encrypted_label(dns_encrypted, dns_leak)
        return '⚪ Non déterminé' unless dns_encrypted.is_a?(Hash)

        base = dns_encrypted[:message] || '⚪ Non déterminé'
        return base unless dns_encrypted[:level] == :present
        return base unless Array(dns_encrypted[:methods]).include?('DNSCrypt')

        detail = dns_leak.is_a?(Hash) ? dns_leak[:evidence_detail] : nil
        return base unless detail.is_a?(Array)

        defaults = detail.select { |item| item.is_a?(Hash) && item[:default_resolver] == true && loopback_dns_ip?(item[:ip]) }
        return base if defaults.empty?
        return base unless defaults.all? { |item| item[:process].to_s.downcase.include?('dnscrypt') }

        '🟡 DNSCrypt probable : résolveur par défaut = dnscrypt-proxy (amont chiffré non lu)'
      end

      # « DNS Chiffré » = présence du processus dnscrypt-proxy seulement ;
      # si le résolveur par défaut est autre/non identifié, le menu le dit.
      def self.dns_encrypted_menu_lines(dns_encrypted, dns_leak)
        return [] unless dns_encrypted.is_a?(Hash) && Array(dns_encrypted[:methods]).include?('DNSCrypt')

        detail = dns_leak.is_a?(Hash) ? dns_leak[:evidence_detail] : nil
        return [] unless detail.is_a?(Array)

        defaults = detail.select { |item| item.is_a?(Hash) && item[:default_resolver] == true && loopback_dns_ip?(item[:ip]) }
        return [] if defaults.empty?
        return [] if defaults.any? { |item| item[:process].to_s.downcase.include?('dnscrypt') }

        endpoint = defaults.map { |item| item[:port] && item[:port] != 53 ? "#{item[:ip]}:#{item[:port]}" : item[:ip].to_s }.join(', ')
        owners = defaults.map { |item| item[:process] }.compact.uniq
        line = if !owners.empty?
                 "-- ⚠️ dnscrypt-proxy est actif, mais le résolveur par défaut (#{endpoint}) est géré par #{owners.join(', ')}"
               elsif defaults.any? { |item| item[:listener] == :no_listener }
                 "-- ℹ️ dnscrypt-proxy est actif, mais le résolveur par défaut (#{endpoint}) n'a aucune écoute TCP : proxy système ou extension réseau possible ; lien non prouvé"
               else
                 "-- ℹ️ dnscrypt-proxy est actif, mais le lien avec le résolveur par défaut (#{endpoint}) n'est pas prouvé : processus non identifié"
               end
        [sanitize_xbar(line)]
      end

      def self.pf_menu_line(status, firewall)
        reason = firewall.is_a?(Hash) ? firewall[:reason].to_s.strip : ''
        case status
        when :unauthorized
          '-- 🛡️ Pare-feu PF : non vérifiable sans droits root'
        when true
          "-- 🛡️ Pare-feu PF : #{sanitize_xbar(clip(reason.empty? ? 'règle de blocage hors tunnel présente' : reason, 200))}"
        when false
          "-- 🛡️ Pare-feu PF : #{sanitize_xbar(clip(reason.empty? ? 'aucune protection PF observée' : reason, 200))}"
        end
      end

      # Sous-menu Kill Switch : raison + PF ; preuves brutes seulement en --debug.
      def self.ks_menu_lines(ks, firewall_status, firewall, debug = false)
        lines = detail_menu_lines(ks, 12, evidence: debug)
        pf_line = pf_menu_line(firewall_status, firewall)
        lines << pf_line if pf_line
        lines
      end

      def self.ks_title(ks, firewall_status)
        base = sanitize_xbar(ks[:status])
        firewall_status == :unauthorized && ks[:state] == :unknown ? "#{base} — PF illisible sans root" : base
      end

      # [emoji, couleur] du bandeau. Sans IP/pays mesurés : jamais vert, jamais de drapeau.
      def self.header_style(is_denied:, is_allowed:, vpn_active:, country_code:, ip_known:)
        return(vpn_active ? ['🔐 ❓', '#FF8C00'] : ['🌐 ❓', '#888888']) unless ip_known

        flag = EmojiHelper.country_code_to_emoji(country_code)
        emoji = is_denied ? '🚨' : (vpn_active ? "🔐 #{flag}" : "🌐 #{flag}")
        color = if is_denied
                  '#FF0000'
                elsif vpn_active && is_allowed
                  '#006400'
                elsif vpn_active
                  '#FF8C00'
                else
                  '#888888'
                end
        [emoji, color]
      end

      # Score jamais présenté comme complet si des contrôles ne sont pas vérifiés ;
      # v5.9.8 : couverture ≥ 50 % = score_label inchangé (rétrocompatible).
      def self.score_display_label(score, coverage)
        return 'N/D' if score.nil?
        # Couverture ≥ 50 % : score seul (détail N/6 en sous-menu) ; sous 50 %,
        # plafond et « N/6 » affichés.
        return "#{score}%" unless Intelligence::SecurityScore.confidence_capped?(coverage)

        shown = Intelligence::SecurityScore.display_score(score, coverage)
        suffix = "#{coverage[0]}/#{coverage[1]} vérifiés • confiance faible"
        shown < score ? "#{shown}% (plafonné) • #{suffix}" : "#{shown}% • #{suffix}"
      end

      # Sous-menu du score : couverture + contrôles sans preuve (neutres).
      # nil si tout est vérifié ou si la couverture est inconnue.
      def self.coverage_note_line(coverage, unverified)
        return nil unless coverage.is_a?(Array) && coverage.size == 2 && coverage[0] < coverage[1]

        names = unverified.is_a?(Array) && !unverified.empty? ? " • non vérifiés : #{sanitize_xbar(unverified.join(', '))}" : ''
        "-- ℹ️ #{coverage[0]}/#{coverage[1]} contrôles vérifiés#{names} (neutres, jamais comptés comme réussis)"
      end

      def self.score_label(score, coverage)
        return 'N/D' if score.nil?

        label = "#{score}%"
        if coverage.is_a?(Array) && coverage.size == 2 && coverage[0] < coverage[1]
          label += " • partiel (#{coverage[0]}/#{coverage[1]} contrôles vérifiés)"
        end
        label
      end

      def self.app_firewall_ports_line(app_firewall)
        return nil unless app_firewall.is_a?(Hash)

        case app_firewall[:enabled]
        when true
          stealth = app_firewall[:stealth] == true ? ' • mode furtif' : ''
          "-- 🛡️ Pare-feu applicatif : activé#{stealth} (filtre les connexions entrantes par application)"
        when false
          '-- 🛡️ Pare-feu applicatif : DÉSACTIVÉ (aucun filtre applicatif sur ces ports)'
        else
          '-- 🛡️ Pare-feu applicatif : non vérifiable'
        end
      end

      def self.sortable_ip(address)
        IPAddr.new(address.to_s.split('/').first.to_s).to_i
      rescue StandardError
        0
      end

      # Sous-menu Split Tunnel : routes hôte regroupées (passerelle, interface,
      # drapeaux), adresses triées, plafond max_addresses. Cas « tout couvert » :
      # décomptes seuls (l'utile est l'écart, pas l'inventaire).
      def self.split_menu_lines(split_tunnel, max_addresses = 120, fold = false)
        return [] unless split_tunnel.is_a?(Hash)

        lines = []
        reason = split_tunnel[:reason].to_s.strip
                unless reason.empty?
          wrap_reason_lines(reason).each_with_index do |part, index|
            lines << (index.zero? ? "-- ℹ️ #{part}" : "-- #{part}")
          end
        end
        return lines if split_tunnel[:timed_out]

        # v5.9.8 : routes annoncées par VPN Bypass sans route hôte corrélée,
        # nommées (information à vérifier, jamais une fuite confirmée).
        Array(split_tunnel[:missing_announced]).first(8).each do |item|
          next unless item.is_a?(Hash) && item[:address]
          where = case item[:where]
                  when :other_route then "présente via #{item[:via]} (drapeaux #{item[:flags]}), pas en route hôte physique"
                  when :ipv6        then 'IPv6 : non corrélée'
                  else 'absente de la table'
                  end
          lines << "-- ⚠️ Annoncée mais non corrélée : #{sanitize_xbar(item[:address])} (#{sanitize_xbar(where)})"
        end

        # Cas « couvert » : décomptes par groupe + écarts, pas la liste complète
        # (affichage par écarts, v5.8.1).
        covered = split_tunnel[:state] == :ok && split_tunnel[:leak] == false

        groups = {}
        others = []
        Array(split_tunnel[:evidence]).map(&:to_s).each do |raw|
          parts = raw.split
          if parts.size >= 4 && parts[0].match?(%r{\A[0-9a-fA-F:.]+(?:/\d+)?\z}) && parts[1].match?(/\A[0-9a-fA-F:.%\w]+\z/)
            (groups[[parts[1], parts[3], parts[2]]] ||= []) << parts[0]
          elsif !raw.strip.empty?
            others << raw.strip
          end
        end

        if groups.keys.any? { |(_gateway, _iface, flags)| flags.to_s.include?('1') }
          lines << "-- ℹ️ PROTO1 : marquage posé à la création de la route ; indice d'outil, pas une preuve"
        end

        remaining = max_addresses
        ordered_groups = groups.to_a.each_with_index.sort_by { |(_key, addresses), index| [-addresses.size, index] }.map(&:first)
        ordered_groups.each do |(gateway, iface, flags), addresses|
          marker = flags.to_s.include?('1') ? ' • marquage PROTO1' : ''
          lines << "-- #{addresses.size} route(s) hôte via #{sanitize_xbar(gateway)} (#{sanitize_xbar(iface)}) • drapeaux #{sanitize_xbar(flags)}#{marker}"
          next if covered
          ordered = addresses.sort_by { |address| sortable_ip(address) }
          shown = ordered.first(remaining)
          remaining -= shown.size
          # fold : adresses en sous-menu replié ; comportement par défaut inchangé.
          address_prefix = fold ? '----' : '--'
          shown.each_slice(4) { |chunk| lines << "#{address_prefix} #{chunk.map { |address| sanitize_xbar(address) }.join(' · ')}" }
          lines << "-- … +#{ordered.size - shown.size} adresse(s)" if shown.size < ordered.size
        end

        if covered
          lines << "-- ℹ️ Aucun écart : exceptions confirmées (adresses non énumérées)"
        end

        others.first(12).each { |item| lines << "-- #{sanitize_xbar(clip(item, 200))}" }
        lines << "-- … +#{others.size - 12} autre(s)" if others.size > 12
        lines
      end

      def self.firewall_label(status)
        case status
        when true then '🟡 Règle PF détectée (protection non validée)'
        when false then '🔴 Non sécurisé / désactivé'
        when :unauthorized then '🟡 Non vérifiable (droits insuffisants)'
        else '⚪ Non vérifiable'
        end
      end
      private

      def self.sanitize_xbar(str)
        VPNChecker::Helpers.clean_str(str, 'Inconnu').gsub('|', '/').gsub("\n", ' ').strip
      end
    end
  end

  class Application
    # Routes corrélées < routes annoncées : Split rétrograde :ok -> :unknown
    # avant le calcul du score (preuves conservées).
    def self.reconcile_split_tunnel(split_result, vpnb_status)
      return split_result unless split_result.is_a?(Hash) && vpnb_status.is_a?(Hash)
      return split_result unless split_result[:state] == :ok
      return split_result unless vpnb_status[:state] == :detected

      active = vpnb_status[:active_route_count]
      # v5.9.8 : décompte par destination unique quand le détecteur le fournit ;
      # repli sur declared_count (anciens résultats, tests).
      correlated = split_result[:declared_unique_count]
      correlated = split_result[:declared_count] unless correlated.is_a?(Integer)
      return split_result unless active.is_a?(Integer) && correlated.is_a?(Integer)
      return split_result unless active > correlated

      missing = active - correlated
      named = Array(split_result[:missing_announced]).any?
      # Écart exposé une seule fois : raison courte ici, détail en sous-menu.
      reason = "Réconciliation incomplète : #{correlated}/#{active} routes VPN Bypass corrélées ; #{missing} route(s) annoncée(s) absente(s) de la table" +
               (named ? '.' : '. Cause non déterminée.')
      split_result.merge(
        state: :unknown, confidence: [split_result[:confidence].to_i, 45].min,
        leak: nil, detected: true, unknown: true, severity: :unknown,
        reason: reason,
        message: "🟡 Split Tunnel à réconcilier (#{correlated}/#{active} corrélées ; #{missing} manquante#{missing > 1 ? 's' : ''})"
      )
    end

    def initialize
      @lru_cache = Infrastructure::AdaptiveLRUCache.new(50)
    end

    def build_context
      generate_live_context
    end

    def build_offline_context(snapshot, dns_resolver)
      Logger.warn("Connectivité externe non vérifiée par les sondes TCP ; contrôles distants différés.")
      vpn_result = Detectors::VPNDetector.new(snapshot: snapshot).detect
      vpn_active = vpn_result.is_a?(Hash) && vpn_result[:active] == true
      # Contrôles sur observations locales : restent évaluables si sondes externes
      # échouent.
      ks_result = Detectors::KillSwitchDetector.new(snapshot: snapshot).detect(vpn_active: vpn_active)
      split_result = Detectors::SplitTunnelDetector.new(snapshot: snapshot).detect(vpn_active: vpn_active)
      {
        offline: true, connectivity_unverified: true, ip_ok: false, ips: { v4: nil, v6: nil },
        geo: Intelligence::GeoLookupService.new.fallback_geo,
        ptr: nil, vpn: vpn_result,
        ks: ks_result,
        dns_leak: Detectors::BaseDetector.not_applicable_result(reason: 'Connectivité externe non vérifiée : contrôle DNS distant non exécuté.', leak: nil, detected: nil, severity: :unknown, message: '⚪ Fuites DNS non vérifiées (connectivité externe non vérifiée)'),
        webrtc_leak: Detectors::BaseDetector.not_applicable_result(reason: 'Connectivité externe non vérifiée : contrôle navigateur/distant non exécuté.', leak: nil, detected: nil, severity: :unknown, message: '⚪ WebRTC non vérifié (connectivité externe non vérifiée)'),
        tor: Detectors::BaseDetector.not_applicable_result(reason: 'Connectivité externe non vérifiée : contrôle distant non exécuté.', active: nil, message: '⚪ État Tor non vérifié'),
        ipv6: Detectors::LeakDetector.new(snapshot: snapshot).detect_ipv6_leak(snapshot, nil),
        apple_relay: Detectors::BaseDetector.not_applicable_result(reason: 'Connectivité externe non vérifiée : contrôle distant non exécuté.', active: nil, message: '⚪ Apple Relay non vérifié'),
        provider: Detectors::BaseDetector.not_applicable_result(reason: 'Connectivité externe non vérifiée : fournisseur non identifié.', provider: 'Inconnu', type: Enums::InfrastructureType[:UNKNOWN], confidence: 0),
        split_tunnel: split_result,
        dns_encrypted: Detectors::EncryptedDNSDetector.new(snapshot: snapshot).detect,
        app_firewall: Detectors::AppFirewallDetector.new.detect,
        open_ports: [],
        dns_consistency: calculate_dns_consistency(dns_resolver),
        dns_servers: format_dns_servers(dns_resolver),
        perf: { latency: nil, jitter: nil },
        interface: snapshot.default_interface, sec_score: nil,
        firewall_status: Infrastructure::FirewallChecker.rules_ok?,
        fingerprint: nil
      }
    end

    def generate_live_context
      snapshot = Infrastructure::SystemSnapshot.new(cache: @lru_cache)
      dns_resolver = Infrastructure::AdvancedDNSResolver.new(snapshot)

      return build_offline_context(snapshot, dns_resolver) unless Infrastructure::NetTools.internet?

      http_client = Network::HTTPClient.new
      reverse_dns = Intelligence::ReverseDNS.new(http_client: http_client)
      geo_lookup_service = Intelligence::GeoLookupService.new(reverse_dns, http_client: http_client)
      ip_lookup = Intelligence::IPLookupService.new(http_client: http_client)

      ips = ip_lookup.fetch_public_ips(ipv6_lookup: snapshot.ipv6_interface_active?) || { v4: nil, v6: nil }

      geo_and_ptr = geo_lookup_service.fetch_geo_and_ptr(ips[:v4])
      geo = geo_and_ptr[:geo] || {}
      ptr_val = geo_and_ptr[:ptr]
      geo = geo.merge(reverse_dns: ptr_val)

      detectors = {
        vpn: Detectors::VPNDetector.new(snapshot: snapshot, http_client: http_client, dns_resolver: dns_resolver),
        ks: Detectors::KillSwitchDetector.new(snapshot: snapshot, http_client: http_client, dns_resolver: dns_resolver),
        dns_leak: Detectors::DNSLeakDetector.new(snapshot: snapshot, http_client: http_client, dns_resolver: dns_resolver),
        webrtc: Detectors::WebRTCLeakDetector.new(snapshot: snapshot, http_client: http_client, dns_resolver: dns_resolver),
        tor: Detectors::TorDetector.new(snapshot: snapshot, http_client: http_client, dns_resolver: dns_resolver),
        leak: Detectors::LeakDetector.new(snapshot: snapshot, http_client: http_client, dns_resolver: dns_resolver),
        provider: Detectors::ProviderDetector.new(snapshot: snapshot, http_client: http_client, dns_resolver: dns_resolver),
        split_tunnel: Detectors::SplitTunnelDetector.new(snapshot: snapshot, http_client: http_client, dns_resolver: dns_resolver),
        encrypted_dns: Detectors::EncryptedDNSDetector.new(snapshot: snapshot, http_client: http_client, dns_resolver: dns_resolver),
        open_ports: Detectors::OpenPortsDetector.new(snapshot: snapshot, http_client: http_client, dns_resolver: dns_resolver),
        app_firewall: Detectors::AppFirewallDetector.new(snapshot: snapshot, http_client: http_client, dns_resolver: dns_resolver)
      }

      results = {}
      mutex = Mutex.new
      threads = []

      # Pré-chargement synchrone du snapshot pour éviter les conditions de course sur les threads
      snapshot.refresh!

      # Détection synchrone de l'état du VPN (nécessaire pour alimenter les autres détecteurs)
      vpn_res = detectors[:vpn].detect
      results[:vpn] = vpn_res
      vpn_active = vpn_res[:active]

      threads << Thread.new { res = detectors[:provider].detect(geo_info: geo, ip: ips[:v4]); mutex.synchronize { results[:provider] = res } }
      threads << Thread.new { res = detectors[:webrtc].detect(vpn_ip: ips[:v4]); mutex.synchronize { results[:webrtc_leak] = res } }
      threads << Thread.new { res = detectors[:tor].detect(ip: ips[:v4]); mutex.synchronize { results[:tor] = res } }
      threads << Thread.new { res = detectors[:leak].detect_ipv6_leak(snapshot, ips[:v6]); mutex.synchronize { results[:ipv6] = res } }
      threads << Thread.new { res = detectors[:encrypted_dns].detect; mutex.synchronize { results[:dns_encrypted] = res } }
      threads << Thread.new {
        res = detectors[:open_ports].detect_result
        mutex.synchronize { results[:open_ports_status] = res; results[:open_ports] = res[:ports] }

        # OPTIMISATION : réutilisation des résultats de SystemSnapshot pour ne
        # pas relancer lsof/netstat/ps (netstat_runner injecté => lsof écarté).
        ps_hash = snapshot.ps_procs
        netstat_runner = lambda do
          { success: true, stdout: snapshot.netstat_output.to_s, stderr: '' }
        end
        ps_runner = lambda do |pids|
          stdout = pids.map do |pid|
            name = ps_hash[pid]
            name ? "  #{pid} #{name}\n" : ''
          end.join
          { success: true, stdout: stdout, stderr: '' }
        end

        # Meilleur effort : si l'attribution dépasse le délai global, la liste de base est conservée.
        enriched = detectors[:open_ports].attribute_processes(
          res[:ports],
          netstat_runner: netstat_runner,
          ps_runner: ps_runner
        )
        mutex.synchronize { results[:open_ports] = enriched }
      }
      threads << Thread.new { res = Infrastructure::FirewallChecker.check_result; mutex.synchronize { results[:firewall] = res; results[:firewall_status] = res[:firewall_status] } }
      threads << Thread.new { res = detectors[:app_firewall].detect; mutex.synchronize { results[:app_firewall] = res } }
      threads << Thread.new { res = Intelligence::PerformanceMonitor.measure(internet_available: true); mutex.synchronize { results[:perf] = res } }
      threads << Thread.new { res = detectors[:ks].detect(vpn_active: vpn_active); mutex.synchronize { results[:ks] = res } }
      threads << Thread.new { res = detectors[:dns_leak].detect(vpn_active: vpn_active); mutex.synchronize { results[:dns_leak] = res } }
      threads << Thread.new { res = detectors[:split_tunnel].detect(vpn_active: vpn_active); mutex.synchronize { results[:split_tunnel] = res } }

      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + VPNChecker::Config::THREADS_DEADLINE
      threads.each do |t|
        remaining = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
        t.join([remaining, 0.0].max) if remaining > 0
      end
      threads.each do |t|
        next unless t.alive?
        t.kill
        t.join(0.05)
      end

      vpn_result          = results[:vpn]
      provider_result     = results[:provider] || Detectors::BaseDetector.timeout_result(provider: 'Inconnu', type: Enums::InfrastructureType[:UNKNOWN])
      webrtc_result       = results[:webrtc_leak] || Detectors::BaseDetector.timeout_result(leak: nil, message: '⚪ Non vérifiable (timeout)')
      tor_result          = results[:tor] || Detectors::BaseDetector.timeout_result(active: nil, message: '🟡 État Tor non vérifiable (délai dépassé)')
      ipv6_result         = results[:ipv6] || Detectors::BaseDetector.timeout_result(leak: nil, message: '⚪ Non vérifiable (timeout)', active: false)
      dns_encrypted       = results[:dns_encrypted] || Detectors::BaseDetector.timeout_result(encrypted: nil, methods: [], message: '⚪ Non vérifié (délai dépassé)')
      open_ports_result   = results[:open_ports] || []
      firewall_check      = results[:firewall] || Infrastructure::FirewallChecker.check_result
      firewall_status     = firewall_check[:firewall_status]
      app_firewall_result = results[:app_firewall] || Detectors::BaseDetector.timeout_result(enabled: nil, message: '⚪ Non vérifié (délai dépassé)')
      open_ports_status   = results[:open_ports_status] || Detectors::BaseDetector.timeout_result(ports: [], reason: 'Collecte des ports non terminée (délai) : liste vide ≠ aucun port.')
      perf                = results[:perf] || { latency: nil, jitter: nil }
      ks_result = results[:ks] || Detectors::BaseDetector.timeout_result(status: '🟡 Kill Switch non vérifiable (délai dépassé)', broken: nil, reason: 'Le détecteur n’a pas terminé dans le délai imparti.')
      dns_leak_result     = results[:dns_leak] || Detectors::BaseDetector.timeout_result(leak: nil, message: '⚪ Non vérifiable (timeout)')
      split_tunnel_result = results[:split_tunnel] || Detectors::BaseDetector.timeout_result(leak: nil, message: '🟡 Split Tunnel non vérifiable (délai dépassé)')

      # Même instant logique verdict/score/rendu : CLI lue une fois, réconciliation
      # avant SecurityScore.calculate.
      vpnb_status = Infrastructure::VPNBypassSource.status
      split_tunnel_result = self.class.reconcile_split_tunnel(split_tunnel_result, vpnb_status)

      dns_consistency     = calculate_dns_consistency(dns_resolver)
      ip_ok               = !Infrastructure::SecureDiskCache.invalid_value?(ips[:v4])

      base_context = {
        ips: ips, geo: geo, ptr: ptr_val, vpn: vpn_result, ks: ks_result,
        dns_leak: dns_leak_result, webrtc_leak: webrtc_result, tor: tor_result,
        ipv6: ipv6_result, provider: provider_result,
        split_tunnel: split_tunnel_result, vpnb_status: vpnb_status, dns_encrypted: dns_encrypted,
        open_ports: open_ports_result,
        dns_consistency: dns_consistency,
        dns_servers: format_dns_servers(dns_resolver),
        calculated_tunnel_dns: dns_resolver.detected_tunnel_dns,
        perf: perf, interface: snapshot.default_interface, ip_ok: ip_ok, offline: false,
        firewall_status: firewall_status,
        firewall: firewall_check,
        app_firewall: app_firewall_result,
        open_ports_status: open_ports_status
      }

      calculated_score = Intelligence::SecurityScore.calculate(base_context)
      score_coverage = Intelligence::SecurityScore.coverage(base_context)
      live_context_data = Renderers::ContextBuilder.new.generate_live_context(snapshot, geo)

      base_context.merge(
        sec_score: calculated_score,
        score_coverage: score_coverage,
        live_context: live_context_data,
        fingerprint: live_context_data[:fingerprint]
      )
    end

    def render
      Timeout.timeout(VPNChecker::Config::MAX_TOTAL_TIMEOUT) do
        context = build_context
        Renderers::XbarRenderer.render(context)
      end
    rescue Timeout::Error => e
      Logger.log_timeout("Application#render (Global MAX_TOTAL_TIMEOUT)", "#{VPNChecker::Config::MAX_TOTAL_TIMEOUT}s dépassés")
      puts "🚨 ALERTE Timeout | color=orange"
      puts "---"
      puts "Exécution trop lente (>#{VPNChecker::Config::MAX_TOTAL_TIMEOUT}s)"
    end

    private

    def calculate_dns_consistency(dns_resolver)
      dns_servers = Array(dns_resolver.dns_servers).compact
      return '⚪ Non vérifiable' if dns_servers.empty?

      parsed = dns_servers.map do |server|
        addr = IPAddr.new(server) rescue nil
        [server, addr]
      end.select { |_server, addr| !addr.nil? }
      return '⚪ Non vérifiable' if parsed.empty?

      has_local = parsed.any? do |_server, addr|
        addr.loopback? || addr.private?
      end
      has_trusted_public = parsed.any? do |server, addr|
        addr.ipv4? && TRUSTED_DNS.include?(server)
      end

      if has_local && has_trusted_public
        '🟡 Configuration DNS mixte (heuristique)'
      else
        # Cette méthode ne prouve pas à elle seule le chemin réseau des requêtes.
        '⚪ Configuration observée, chemin non vérifié'
      end
    end

    def format_dns_servers(dns_resolver)
      # Étiqueteur unique du renderer (charte, point 17) ; corrige la rétention
      # d'`addr` entre itérations de l'ancienne version.
      dns_resolver.dns_servers
                  .map { |dns| Renderers::XbarRenderer.dns_server_label(dns) }
                  .uniq
    end
  end

# === DEV:TESTS BEGIN — TestRunner (absent de la version user) ===
  class TestRunner
    EXPECTED_LOTS = 51

    def self.run!
      puts "=== Suite de Tests v#{APP_VERSION} VPNChecker ==="
      tests_passed = 0
      tests_failed = 0

      # Regroupement thématique (v5.8.1) : begin/rescue par lot, échec isolé.
      # Couverture attendue : 51 lots atomiques (Lot 43 : compatibilité JSON CLI VPN Bypass ;
      # Lot 44 : champs additifs ignorés, schémas non élargis ; Lot 45 : fixtures
      # RÉELLES status / routes.active / why, engine_state typé, why-check ;
      # Lot 46 : why-check détaillé + corrélation routes.active, ellipse, libellé moteur ;
      # Lot 47 : enveloppe d'erreur CLI réelle (timeout), libellé, interruption why-check ;
      # Lot 48 : délai du PLUGIN (1,5 s / 8 s) distingué d'une erreur renvoyée par la CLI ;
      # Lot 49 : fixture RÉELLE « helper non autorisé » (helperReady false, 0 route) ;
      # Lot 50 : contexte VPN Bypass dans why-check (contournement non appliqué) ;
      # Lot 51 : fixtures RÉELLES état nominal (21 routes) + routes.active texte, ellipse DNS).
      @current_family = nil
      family = lambda do |name|
        return if @current_family == name
        @current_family = name
        puts "\n━━ #{name}"
      end

      family.call('Fondations & fixtures de routage')
      # 1. Test valid_ip?
      begin
        raise "IPv4 valide rejetée" unless VPNChecker.valid_ip?("1.1.1.1")
        raise "IPv6 valide non canonique rejetée" unless VPNChecker.valid_ip?("2001:db8::1")
        raise "IP invalide acceptée" if VPNChecker.valid_ip?("999.999.999.999")
        tests_passed += 1
        puts "✅ valid_ip? : PASS"
     rescue StandardError => e
        tests_failed += 1
        puts "❌ valid_ip? : FAIL (#{e.message})"
      end

      # 2. Test WireGuard / VPN absent / utun route fixture
      begin
        netstat_fixture = <<~NETSTAT
          Routing tables
          Internet:
          Destination        Gateway            Flags             Netif Expire
          default            10.0.0.1           UGSc              utun4
          default            192.168.1.1        UGScg             en0
        NETSTAT
        snap = VPNChecker::Infrastructure::RouteSnapshot.new(netstat_fixture)
        raise "Route utun non détectée" unless snap.vpn_route_override?
        tests_passed += 1
        puts "✅ Fixture Route utun / WireGuard : PASS"
      rescue StandardError => e
        tests_failed += 1
        puts "❌ Fixture Route utun / WireGuard : FAIL (#{e.message})"
      end

      family.call('Kill Switch & Split Tunnel (P0)')
      # 3. Tests P0 Kill Switch / Split Tunnel : contrats et routes
      begin
        ks = VPNChecker::Detectors::KillSwitchDetector.new(snapshot: VPNChecker::Infrastructure::SystemSnapshot.new)
        raise "Kill Switch API detect absente" unless ks.respond_to?(:detect)

        split = VPNChecker::Detectors::SplitTunnelDetector.new(snapshot: VPNChecker::Infrastructure::SystemSnapshot.new)
        raise "Split Tunnel API detect absente" unless split.respond_to?(:detect)

        protected_fixture = <<~NETSTAT
          Routing tables
          Internet:
          Destination        Gateway            Flags             Netif
          0/1                10.8.0.1           UGSc              utun4
          128/1              10.8.0.1           UGSc              utun4
          default            192.168.1.1        UGScg             en0
        NETSTAT
        route = VPNChecker::Infrastructure::RouteSnapshot.new(protected_fixture)
        raise "Route physique non identifiée" unless route.find_physical_default_gateway == '192.168.1.1'
        raise "Route VPN non identifiée" unless route.vpn_tunnel_active?

        tests_passed += 1
        puts "✅ Contrats P0 Kill Switch / Split Tunnel : PASS"
      rescue StandardError => e
        tests_failed += 1
        puts "❌ Contrats P0 Kill Switch / Split Tunnel : FAIL (#{e.message})"
      end

      # 3b. Liste blanche Split Tunnel (item 9) : IP et domaines de confiance
      begin
        raise "whitelisted_domain? positif" unless VPNChecker.whitelisted_domain?('www.impots.gouv.fr')
        raise "whitelisted_domain? négatif" if VPNChecker.whitelisted_domain?('impots.gouv.fr.malveillant.example')
        raise "whitelisted_ip? positif" unless VPNChecker.whitelisted_ip?('192.168.0.1')
        raise "whitelisted_ip? négatif" if VPNChecker.whitelisted_ip?('203.0.113.9')

        # Détecteur avec reverse DNS simulé, sans requête réseau : deux
        # destinations de confiance, la troisième jamais résolue (plafond 2).
        fake_reverse_dns = Class.new do
          # Hash littéral : assignation de constante interdite dans un bloc.
          def lookup(ip)
            {
              '203.0.113.7'   => 'www.impots.gouv.fr',
              '198.51.100.25' => 'www.cic.fr'
            }[ip]
          end
        end.new

        # Source déclarée désactivée : verdicts de la liste blanche inchangés.
        no_bypass = Object.new
        def no_bypass.declared_addresses; [].freeze; end
        def no_bypass.declared?(_addresses, _destination); false; end

        leak_fixture = VPNChecker::Infrastructure::RouteSnapshot.new(
          "203.0.113.7       192.168.1.1      UGHS1             en0\n" \
          "198.51.100.25     192.168.1.1      UGHS              en0\n"
        )
        detector_ok = VPNChecker::Detectors::SplitTunnelDetector.new(
          snapshot: leak_fixture, reverse_dns: fake_reverse_dns, bypass_source: no_bypass
        )
        result_ok = detector_ok.detect(vpn_active: true)
        raise "PTR seul ne doit pas créer une exception sûre (#{result_ok[:message]})" unless result_ok[:state] == :unknown && result_ok[:leak].nil? && result_ok[:detected] == true

        mixed_fixture = VPNChecker::Infrastructure::RouteSnapshot.new(
          "203.0.113.7       192.168.1.1      UGHS1             en0\n" \
          "198.51.100.25     192.168.1.1      UGHS              en0\n" \
          "203.0.113.9       192.168.1.1      UGHS              en0\n"
        )
        detector_mixed = VPNChecker::Detectors::SplitTunnelDetector.new(
          snapshot: mixed_fixture, reverse_dns: fake_reverse_dns, bypass_source: no_bypass
        )
        result_mixed = detector_mixed.detect(vpn_active: true)
        raise "Destination non vérifiée mal classée (#{result_mixed[:message]})" unless result_mixed[:state] == :unknown && result_mixed[:detected] == true
        raise "PTR seul ne doit pas être présenté comme une route de confiance" if result_mixed[:message].to_s.include?('liste blanche')

        # Source déclarée VPN Bypass : extraction agnostique puis verdicts.
        sample_status = 'mode: bypass | routed: 203.0.113.9 10.0.0.0/24 | schema 4'
        extracted = VPNChecker::Infrastructure::VPNBypassSource.extract_addresses(sample_status)
        raise "Extraction : adresse déclarée absente" unless extracted.any? { |a| a.to_string == '203.0.113.9' }
        raise "Extraction : préfixe CIDR mal lu" unless extracted.any? { |a| a.to_string == '10.0.0.0' && a.prefix == 24 }
        raise "Appartenance /24 déclarée non reconnue" unless VPNChecker::Infrastructure::VPNBypassSource.declared?(extracted, '10.0.0.7')
        raise "Adresse hors périmètre acceptée" if VPNChecker::Infrastructure::VPNBypassSource.declared?(extracted, '203.0.113.99')

        fake_bypass = Object.new
        def fake_bypass.declared_addresses; [IPAddr.new('203.0.113.9')].freeze; end
        def fake_bypass.declared?(addresses, destination)
          addresses.any? { |a| a.include?(IPAddr.new(destination.to_s)) }
        end

        # Fixture mixte avec l'IP résiduelle déclarée : tout couvert -> :ok.
        result_declared = VPNChecker::Detectors::SplitTunnelDetector.new(
          snapshot: mixed_fixture, reverse_dns: fake_reverse_dns, bypass_source: fake_bypass
        ).detect(vpn_active: true)
        raise "Une route déclarée ne doit pas blanchir les autres routes (#{result_declared[:message]})" unless result_declared[:state] == :unknown && result_declared[:message].to_s.include?('VPN Bypass')

        # 4e destination ni listée ni déclarée : verdict prudent, catégories couvertes mentionnées.
        partial_fixture = VPNChecker::Infrastructure::RouteSnapshot.new(
          "203.0.113.7       192.168.1.1      UGHS1             en0\n" \
          "203.0.113.9       192.168.1.1      UGHS              en0\n" \
          "203.0.113.99      192.168.1.1      UGHS              en0\n"
        )
        result_partial = VPNChecker::Detectors::SplitTunnelDetector.new(
          snapshot: partial_fixture, reverse_dns: fake_reverse_dns, bypass_source: fake_bypass
        ).detect(vpn_active: true)
        raise "Route non déclarée mal classée (#{result_partial[:message]})" unless result_partial[:state] == :unknown && result_partial[:detected] == true
        raise "PTR ne doit pas être assimilé à une liste blanche" if result_partial[:message].to_s.include?('liste blanche')
        raise "Mention VPN Bypass absente" unless result_partial[:message].to_s.include?('VPN Bypass')

        # Recoupement pare-feu (v5.8.5) : affichage seul, verdict/score inchangés.
        vpnb_src = VPNChecker::Infrastructure::VPNBypassSource
        pf_on   = { state: :ok, evidence: ['pf: règle block out hors utun9'] }
        pf_off  = { state: :warning, evidence: ['pf: statut différent de Enabled'] }
        pf_unknown = { state: :unknown, evidence: ['pfctl -s info: échec'] }
        raise "Recoupement cohérent actif non détecté" unless vpnb_src.pf_cross_check({ firewall_state: 'on' }, pf_on).to_s.include?('cohérent')
        raise "Divergence pare-feu non signalée" unless vpnb_src.pf_cross_check({ firewall_state: 'on' }, pf_off).to_s.include?('Divergence')
        raise "PF local inconnu doit produire nil" unless vpnb_src.pf_cross_check({ firewall_state: 'on' }, pf_unknown).nil?
        raise "Annonce VPN Bypass inconnue doit produire nil" unless vpnb_src.pf_cross_check({}, pf_on).nil?
        raise "État PF local mal dérivé (désactivé)" unless vpnb_src.pf_local_state(pf_off) == :disabled
        raise "État PF local mal dérivé (activé)" unless vpnb_src.pf_local_state(pf_on) == :enabled
        raise "État PF local non inconnu" unless vpnb_src.pf_local_state(pf_unknown).nil?

        # Analyse du format réel `vpnb status --json` via parse_status (sans CLI).
        real_json = '{"ok":true,"result":{"defaultRouteId":"DB08376B-8812-4F76-A236-7C698580A0CE","mode":"bypass","routes":[{"egress":"vpnDefault","enabled":true,"hasPassword":false,"hasProxyUser":false,"id":"DB08376B-8812-4F76-A236-7C698580A0CE","name":"Corporate VPN"},{"egress":"direct","enabled":true,"hasPassword":false,"hasProxyUser":false,"id":"3A334E14-A8DE-480B-A994-05A9C9952E3B","name":"Direct"}],"runtime":{"appVersion":"6.0.5","enforcedRouteCount":33,"enforcing":true,"helperReady":true,"helperState":"Assistant installé","vpnConnected":true,"vpnInterface":"utun10","vpnType":"OpenVPN"},"schemaVersion":2,"supportedVersion":1},"v":1}'
        real_meta = vpnb_src.parse_status(real_json)
        raise "Interface tunnel VPN Bypass non extraite (#{real_meta[:vpn_interface]})" unless real_meta[:vpn_interface] == 'utun10'
        raise "Type de tunnel non extrait (#{real_meta[:vpn_type]})" unless real_meta[:vpn_type] == 'OpenVPN'
        raise "Profil par défaut non résolu via defaultRouteId (#{real_meta[:active_profile]})" unless real_meta[:active_profile].to_s == 'Corporate VPN'
        # defaultRouteId -> routes[].id ; UUID absent -> profil nil, sans supposition.
        direct_meta = vpnb_src.parse_status(real_json.sub('"defaultRouteId":"DB08376B-8812-4F76-A236-7C698580A0CE"', '"defaultRouteId":"3A334E14-A8DE-480B-A994-05A9C9952E3B"'))
        raise "Profil Direct non résolu (#{direct_meta[:active_profile]})" unless direct_meta[:active_profile].to_s == 'Direct'
        orphan_meta = vpnb_src.parse_status(real_json.sub('"defaultRouteId":"DB08376B-8812-4F76-A236-7C698580A0CE"', '"defaultRouteId":"00000000-0000-0000-0000-000000000000"'))
        raise "Profil doit rester nil pour un UUID inconnu" unless orphan_meta[:active_profile].nil?
        raise "Version app VPN Bypass non extraite (#{real_meta[:app_version]})" unless real_meta[:app_version] == '6.0.5'
        raise "mode non extrait du JSON réel" unless real_meta[:mode] == 'bypass'
        raise "enforcing non extrait du JSON réel" unless real_meta[:enforcing] == 'true'
        raise "route_count non extrait du JSON réel (enforcedRouteCount)" unless real_meta[:route_count] == 33
        raise "vpnConnected non extrait" unless real_meta[:vpn_connected] == 'true'
        raise "helperReady non extrait" unless real_meta[:helper_ready] == 'true'
        raise "helperState non extrait" unless real_meta[:helper_state] == 'Assistant installé'
        raise "schemaVersion non extraite" unless real_meta[:schema_version] == 2
        raise "format_unverified doit être faux en schemaVersion 2" if real_meta[:format_unverified]
        raise "state attendu :detected" unless real_meta[:state] == :detected
        raise "firewall_state doit rester nil au format réel 6.0.5" unless real_meta[:firewall_state].nil?
        raise "recoupement pare-feu doit rester nil sans firewall:" unless vpnb_src.pf_cross_check(real_meta, pf_on).nil?

        # Décision k : JSON invalide / ok:false / result absent -> :unknown,
        # pas de repli sur l'ancien format texte 5.5.2.
        legacy_text = "helper: Assistant installé  vpn: utun10  routes: 33  enforcing: true  app: 5.5.2\nmode: bypass\n"
        invalid_meta = vpnb_src.parse_status(legacy_text)
        raise "Sortie texte 5.5.2 doit être :unknown (décision k)" unless invalid_meta[:state] == :unknown
        raise "parse_error attendu :invalid_json" unless invalid_meta[:parse_error] == :invalid_json
        not_ok_meta = vpnb_src.parse_status('{"ok":false,"result":{},"v":1}')
        raise "ok:false doit donner :unknown" unless not_ok_meta[:state] == :unknown && not_ok_meta[:parse_error] == :envelope_not_ok
        no_result_meta = vpnb_src.parse_status('{"ok":true,"v":1}')
        raise "result absent doit donner :unknown" unless no_result_meta[:state] == :unknown && no_result_meta[:parse_error] == :missing_result

        # Schéma absent/invalide/futur : aucune interprétation à l'aveugle.
        future_meta = vpnb_src.parse_status(real_json.sub('"schemaVersion":2', '"schemaVersion":9'))
        raise "schemaVersion 9 doit rester UNKNOWN" unless future_meta[:state] == :unknown && future_meta[:parse_error] == :unsupported_schema
        missing_schema = vpnb_src.parse_status(real_json.sub('"schemaVersion":2,', ''))
        raise "schemaVersion absent doit rester UNKNOWN" unless missing_schema[:state] == :unknown
        malformed_count = vpnb_src.parse_status(real_json.sub('"enforcedRouteCount":33', '"enforcedRouteCount":"33"'))
        raise "route_count non entier doit rester UNKNOWN" unless malformed_count[:state] == :unknown

        # Libellé 🟡 (décisions h/k) tant que toutes les conditions ne sont pas réunies.
        renderer = VPNChecker::Renderers::XbarRenderer
        iface_warning = renderer.vpn_interface_divergence(real_meta, 'Viscosity (utun0)')
        raise "Divergence utun0/utun10 non signalée" unless iface_warning && iface_warning.include?('utun0') && iface_warning.include?('utun10')
        raise "Même interface : aucune divergence attendue" unless renderer.vpn_interface_divergence(real_meta, 'Viscosity (utun10)').nil?
        lbl_on = renderer.vpnb_bypass_label(real_meta.merge(active_route_count: 33))
        raise "🟢 attendu avec 33 routes actives + enforcing + helper prêt (#{lbl_on[0, 2]})" unless lbl_on.start_with?('🟢')
        raise "Type de tunnel absent du libellé 🟢" unless lbl_on.include?('(OpenVPN)')
        lbl_zero = renderer.vpnb_bypass_label(real_meta.merge(active_route_count: 0))
        raise "🟡 attendu sans route active (#{lbl_zero[0, 2]})" unless lbl_zero.start_with?('🟡')
        lbl_enf = renderer.vpnb_bypass_label(real_meta.merge(active_route_count: 33, enforcing: nil))
        raise "🟡 attendu sans enforcing confirmé (#{lbl_enf[0, 2]})" unless lbl_enf.start_with?('🟡')
        lbl_helper = renderer.vpnb_bypass_label(real_meta.merge(active_route_count: 33, helper_ready: 'false'))
        raise "🟡 attendu helper non prêt (#{lbl_helper[0, 2]})" unless lbl_helper.start_with?('🟡')
        raise "helper non prêt doit être explicite" unless lbl_helper.include?('helper non prêt')
        lbl_future = renderer.vpnb_bypass_label(future_meta)
        raise "🟡 attendu en schéma non pris en charge" unless lbl_future.start_with?('🟡')
        raise "Schéma non pris en charge doit rester non vérifiable" unless lbl_future.include?('illisible')
        lbl_unknown = renderer.vpnb_bypass_label(invalid_meta)
        raise "🟡 attendu en état illisible" unless lbl_unknown.start_with?('🟡')
        raise "État illisible doit être explicité" unless lbl_unknown.include?('illisible')
        # Raisons distinctes dans le libellé (décision i) : « sans réponse » vs
        # « sortie illisible ».
        lbl_noanswer = renderer.vpnb_bypass_label({ state: :unknown, status_error: :command_failed })
        raise "🟡 attendu sans réponse" unless lbl_noanswer.start_with?('🟡')
        raise "« sans réponse » doit être explicite" unless lbl_noanswer.include?('sans réponse')
        lbl_generic = renderer.vpnb_bypass_label({ state: :unknown })
        raise "🟡 attendu en état unknown générique" unless lbl_generic.start_with?('🟡')
        # Fixture du défaut xbar : octets UTF-8 étiquetés US-ASCII ; force_utf8
        # retague et écrête.
        bad_encoding = "Assistant installé — error".dup.force_encoding(Encoding::US_ASCII)
        raise "Fixture US-ASCII doit être invalide" if bad_encoding.valid_encoding?
        normalized = vpnb_src.force_utf8(bad_encoding)
        raise "force_utf8 doit retagger en UTF-8" unless normalized.encoding == Encoding::UTF_8 && normalized.valid_encoding?
        raise "match? doit passer après normalisation" unless normalized.match?(/\berror\b/i)
        raise "Contenu altéré par la normalisation" unless normalized.include?('installé')
        raise "Octets réellement invalides non écrêtés" unless vpnb_src.force_utf8("ab\xC3".dup.force_encoding(Encoding::US_ASCII)).valid_encoding?
        # v5.9.2 (P2, item 1.11) : note contextuelle en mode vpn-only.
        lbl_vpnonly = renderer.vpnb_bypass_label(real_meta.merge(mode: 'vpn-only'))
        raise "Note vpn-only attendue" unless lbl_vpnonly.include?('vpn-only : sites listés bloqués')

        # Recoupement VPN annoncé/local : divergence affichée, cohérence silencieuse.
        raise "Divergence VPN attendue (annoncé connecté, local inactif)" unless renderer.vpn_announced_divergence(real_meta, false).to_s.include?('Divergence')
        raise "Divergence VPN attendue (annoncé non connecté, local actif)" unless renderer.vpn_announced_divergence(real_meta.merge(vpn_connected: 'false'), true).to_s.include?('Divergence')
        raise "Cohérence annoncée/locale doit rester silencieuse" unless renderer.vpn_announced_divergence(real_meta, true).nil?
        raise "vpnConnected absent doit rester silencieux" unless renderer.vpn_announced_divergence(real_meta.merge(vpn_connected: nil), false).nil?
        raise "État non détecté doit rester silencieux" unless renderer.vpn_announced_divergence(invalid_meta, true).nil?

        tests_passed += 1
        puts "✅ Split Tunnel : IP statique / VPN Bypass ; PTR non fiable : PASS"
      rescue StandardError => e
        tests_failed += 1
        puts "❌ Liste blanche Split Tunnel : FAIL (#{e.message})"
      end

      # 4. Tests ciblés des trois corrections urgentes
      begin
        # Kill Switch : une route physique seule ne permet jamais de conclure "protected".
        physical_fixture = <<~NETSTAT
          Routing tables
          Internet:
          Destination        Gateway            Flags             Netif
          0/1                10.8.0.1           UGSc              utun4
          128/1              10.8.0.1           UGSc              utun4
          default            192.168.1.1        UGScg             en0
        NETSTAT
        ks_route = VPNChecker::Infrastructure::RouteSnapshot.new(physical_fixture)
        ks_snapshot = Struct.new(:routing_table).new(ks_route)
        ks_result = VPNChecker::Detectors::KillSwitchDetector.new(snapshot: ks_snapshot).detect(vpn_active: true)
        raise "Kill Switch conclut à tort protected" unless ks_result[:state] == :unknown

        # Kill Switch : blackhole sans route physique = preuve positive.
        protected_fixture = <<~NETSTAT
          Routing tables
          Internet:
          Destination        Gateway            Flags             Netif
          0/1                10.8.0.1           UGSc              utun4
          128/1              10.8.0.1           UGSc              utun4
          default            0.0.0.0            U                 blackhole lo0
        NETSTAT
        ks_protected_route = VPNChecker::Infrastructure::RouteSnapshot.new(protected_fixture)
        ks_protected_snapshot = Struct.new(:routing_table).new(ks_protected_route)
        ks_protected = VPNChecker::Detectors::KillSwitchDetector.new(snapshot: ks_protected_snapshot).detect(vpn_active: true)
        raise "Kill Switch affirme à tort une protection prouvée" unless ks_protected[:state] == :unknown && !ks_protected[:protection_proven] && ks_protected[:evidence].any? { |line| line.match?(/default.*blackhole|blackhole.*default/i) }

        # Une route blackhole non liée à la route par défaut ne prouve pas le Kill Switch.
        unrelated_blackhole_fixture = <<~NETSTAT
          Routing tables
          Internet:
          Destination        Gateway            Flags             Netif
          0/1                10.8.0.1           UGSc              utun4
          128/1              10.8.0.1           UGSc              utun4
          blackhole          203.0.113.7        U                 lo0
        NETSTAT
        unrelated_route = VPNChecker::Infrastructure::RouteSnapshot.new(unrelated_blackhole_fixture)
        unrelated_snapshot = Struct.new(:routing_table).new(unrelated_route)
        unrelated_result = VPNChecker::Detectors::KillSwitchDetector.new(snapshot: unrelated_snapshot).detect(vpn_active: true)
        raise "Route blackhole non pertinente considérée comme preuve" unless unrelated_result[:state] == :unknown

        # Split Tunnel : route hôte publique physique = candidat à vérifier,
        # pas preuve de fuite (peut être l'endpoint du VPN).
        split_snapshot = Struct.new(:routes).new([
          '8.8.8.8 192.168.1.1 UGHS en0',
          '172.31.0.0/16 192.168.1.1 UGSc en0'
        ])
        split_result = VPNChecker::Detectors::SplitTunnelDetector.new(snapshot: split_snapshot).detect(vpn_active: true)
        raise "Route candidate mal interprétée comme fuite confirmée" unless split_result[:state] == :unknown && split_result[:leak].nil? && split_result[:detected] == true
        raise "Message Split Tunnel trop affirmatif" unless split_result[:message].include?('fuite non confirmée')
        raise "Route privée classée à tort comme fuite" unless split_result[:evidence].none? { |line| line.start_with?('172.31.') }

        # Catalina : voisins IPv6 link-local avec scope (%en0/%en1), jamais des
        # routes Internet.
        scoped_link_local = Struct.new(:routes).new([
          'fe80::2:2d63:ee04:dd6d%en1  ce:9f:6d:81:43  UHLWI  en1',
          'fe80::802:e801:107a:3a4%en0  de:49:66:c1:24:db  UHLWIi en0'
        ])
        scoped_result = VPNChecker::Detectors::SplitTunnelDetector.new(snapshot: scoped_link_local).detect(vpn_active: true)
        raise "IPv6 link-local scoped interprété comme route publique" if scoped_result[:evidence].any? { |line| line.include?('fe80::') && line.match?(/via interface physique/) }
        raise "IPv6 link-local scoped compté comme fuite" unless scoped_result[:leak].nil?

        # CommandExecutor : sortie normale et timeout sans exception de thread.
        command_ok = VPNChecker::Infrastructure::CommandExecutor.run(
          RbConfig.ruby, '-e', 'STDOUT.write("stdout-ok"); STDERR.write("stderr-ok")', timeout: 2
        )
        raise "CommandExecutor perd stdout" unless command_ok[:stdout] == 'stdout-ok'
        raise "CommandExecutor perd stderr" unless command_ok[:stderr] == 'stderr-ok'
        raise "CommandExecutor signale un échec inattendu" unless command_ok[:success]
        5.times do
          repeated = nil
          # Un démarrage de Ruby plus long que le timeout (machine chargée) renvoie
          # « Timeout » : ce n'est pas une perte de stderr -> un nouvel essai ; une
          # vraie perte (stderr/stdout vides ou tronqués) reste une erreur franche.
          2.times do
            repeated = VPNChecker::Infrastructure::CommandExecutor.run(
              RbConfig.ruby, '-e', 'STDOUT.write("out"); STDERR.write("err")', timeout: 5
            )
            break unless repeated[:stderr].to_s.start_with?('Timeout')
          end
          raise "CommandExecutor perd stderr (test répété) : #{repeated.inspect}" unless repeated[:stderr] == 'err'
          raise "CommandExecutor perd stdout (test répété) : #{repeated.inspect}" unless repeated[:stdout] == 'out'
        end

        command_timeout = VPNChecker::Infrastructure::CommandExecutor.run(
          RbConfig.ruby, '-e', 'sleep 2', timeout: 0.1
        )
        raise "CommandExecutor ne signale pas le timeout" unless !command_timeout[:success] && command_timeout[:stderr].to_s.start_with?('Timeout')

        # Une commande non nulle doit préserver son code d'échec et stderr.
        command_fail = VPNChecker::Infrastructure::CommandExecutor.run(
          RbConfig.ruby, '-e', 'STDERR.write("intentional-error"); exit 7', timeout: 2
        )
        raise "CommandExecutor masque stderr d'une commande en échec" unless command_fail[:stderr] == 'intentional-error'
        raise "CommandExecutor masque le code d'échec" if command_fail[:success]

        # Les deux pipes doivent être drainés simultanément, même avec une sortie volumineuse.
        command_large = VPNChecker::Infrastructure::CommandExecutor.run(
          RbConfig.ruby, '-e', 'STDOUT.write("O" * 300000); STDERR.write("E" * 300000)', timeout: 4
        )
        raise "Sortie stdout volumineuse tronquée" unless command_large[:stdout].bytesize == 300000
        raise "Sortie stderr volumineuse tronquée" unless command_large[:stderr].bytesize == 300000
        raise "Commande volumineuse échouée" unless command_large[:success]

        empty_routes = Struct.new(:routes).new([])
        empty_split = VPNChecker::Detectors::SplitTunnelDetector.new(snapshot: empty_routes).detect(vpn_active: true)
        raise "Table de routage vide considérée sûre" unless empty_split[:state] == :unknown && empty_split[:leak].nil?
        unavailable_split = VPNChecker::Detectors::SplitTunnelDetector.new(snapshot: Object.new).detect(vpn_active: true)
        raise "Table de routage absente considérée sûre" unless unavailable_split[:state] == :unknown && unavailable_split[:leak].nil?

        # Contrat commun minimal : les deux détecteurs exposent les mêmes clés structurantes.
        %i[state confidence evidence reason].each do |key|
          raise "Clé contrat absente : #{key}" unless ks_result.key?(key) && split_result.key?(key)
        end

        tests_passed += 1
        puts "✅ Corrections urgentes (contrat / Kill Switch / Split Tunnel) : PASS"
      rescue StandardError => e
        tests_failed += 1
        puts "❌ Corrections urgentes (contrat / Kill Switch / Split Tunnel) : FAIL (#{e.message})"
      end
      # Scénarios additionnels pour le Point 2 (Fixtures Kill Switch / Split Tunnel robustes)
      begin
        # 1. Test Kill Switch : Rupture brutale du tunnel (disparition de l'interface sans blackhole)
        broken_tunnel_fixture = <<~NETSTAT
          Routing tables
          Internet:
          Destination        Gateway            Flags             Netif
          default            192.168.1.1        UGScg             en0
        NETSTAT
        broken_route = VPNChecker::Infrastructure::RouteSnapshot.new(broken_tunnel_fixture)
        broken_snapshot = Struct.new(:routing_table).new(broken_route)
        broken_result = VPNChecker::Detectors::KillSwitchDetector.new(snapshot: broken_snapshot).detect(vpn_active: true)
        raise "Rupture de tunnel mal interprétée (doit être non vérifiable / unknown)" unless broken_result[:state] == :unknown

        # 2. Test Split Tunnel : Mix de routes de contournement et de routes privées
        mixed_split_snapshot = Struct.new(:routes).new([
          '10.0.0.0/8         10.8.0.1           UGSc              utun4',
          '192.168.1.100      192.168.1.1        UGHS              en0',
          '224.0.0.0/4        none               M                 en0'
        ])
        mixed_split_result = VPNChecker::Detectors::SplitTunnelDetector.new(snapshot: mixed_split_snapshot).detect(vpn_active: true)
        raise "Erreur de classification sur les routes mixtes Split Tunnel" unless mixed_split_result.is_a?(Hash)

        tests_passed += 1
        puts "✅ Fixtures additionnelles Kill Switch / Split Tunnel (Point 2) : PASS"
      rescue StandardError => e
        tests_failed += 1
        puts "❌ Fixtures additionnelles Kill Switch / Split Tunnel (Point 2) : FAIL (#{e.message})"
      end

      family.call('Contrats communs & infrastructure')
      # 5. Test Type d'infrastructure
      begin
        det = VPNChecker::Detectors::ProviderDetector.new(snapshot: VPNChecker::Infrastructure::SystemSnapshot.new)
        res = det.detect(geo_info: { org: 'Mullvad VPN', asn: 'AS202298' }, ip: '185.213.154.10')
        raise "Fournisseur VPN non reconnu" unless res[:provider] == 'Mullvad'
        tests_passed += 1
        puts "✅ ProviderDetector (Infrastructure) : PASS"
      rescue StandardError => e
        tests_failed += 1
        puts "❌ ProviderDetector (Infrastructure) : FAIL (#{e.message})"
      end

      # 6. Contrat commun des résultats : normalisation additive
      begin
        base = VPNChecker::Detectors::BaseDetector

        # 6a. Champs historiques conservés ; seuls les champs manquants sont ajoutés.
        legacy = { leak: false, active: true, broken: false, message: 'historique' }
        normalized = base.normalize_result(legacy)
        legacy.each { |key, value| raise "Champ historique modifié : #{key}" unless normalized[key] == value }
        raise "Entrée mutée par la normalisation" unless legacy.keys == %i[leak active broken message]
        problems = base.contract_problems(normalized)
        raise "Contrat invalide : #{problems.join(', ')}" unless problems.empty?
        raise "leak=false doit donner :ok / detected=false / :none" unless normalized[:state] == :ok && normalized[:detected] == false && normalized[:severity] == :none

        # 6b. « Inconnu » n'est jamais converti en « non détecté ».
        unknown = base.normalize_result({ leak: nil, unknown: true, message: 'x' })
        raise "unknown=true doit donner :unknown / detected=nil / :unknown / 0" unless unknown[:state] == :unknown && unknown[:detected].nil? && unknown[:severity] == :unknown && unknown[:confidence] == 0

        # 6c. Valeurs valides existantes jamais écrasées ; état invalide remplacé et conservé.
        kept = base.normalize_result({ state: :unknown, detected: true, leak: nil, severity: :medium, confidence: 45 })
        raise "Valeurs valides écrasées" unless kept[:state] == :unknown && kept[:detected] == true && kept[:severity] == :medium && kept[:confidence] == 45
        invalid = base.normalize_result({ state: :protected, leak: true })
        raise "État invalide non remplacé" unless invalid[:state] == :detected && invalid[:raw_state] == :protected && invalid[:severity] == :high

        # 6d. Idempotence.
        raise "Normalisation non idempotente" unless base.normalize_result(normalized) == normalized

        # 6e. Conventions communes : délai dépassé, erreur, non applicable.
        timeout = base.timeout_result(leak: nil, message: 'délai')
        raise "timeout_result incohérent" unless timeout[:state] == :unknown && timeout[:timed_out] == true && timeout[:detected].nil? && timeout[:confidence] == 0 && timeout[:leak].nil? && timeout[:message] == 'délai'
        failure = base.error_result(RuntimeError.new('boom'), leak: nil)
        raise "error_result incohérent" unless failure[:state] == :error && failure[:detected].nil? && failure[:error] == 'RuntimeError' && failure[:evidence].none? { |line| line.include?('boom') }
        not_applicable = base.not_applicable_result(reason: 'hors ligne', leak: false)
        raise "not_applicable_result incohérent" unless not_applicable[:state] == :not_applicable && not_applicable[:severity] == :none && not_applicable[:detected].nil? && not_applicable[:leak] == false
        [timeout, failure, not_applicable].each do |res|
          res_problems = base.contract_problems(res)
          raise "Contrat invalide (#{res[:state]}) : #{res_problems.join(', ')}" unless res_problems.empty?
        end

        # 6f. Evidence hétérogène : toujours Array<String>, détail d'origine conservé.
        hash_evidence = base.normalize_result({ leak: false, evidence: { tunnel_interface: true } })
        raise "Evidence Hash mal normalisée" unless hash_evidence[:evidence] == ['tunnel_interface=true'] && hash_evidence[:evidence_detail] == { tunnel_interface: true }
        list_evidence = base.normalize_result({ leak: true, evidence: [{ ip: '10.0.0.1', interface: 'en0' }] })
        raise "Evidence Array<Hash> mal normalisée" unless list_evidence[:evidence] == ['ip=10.0.0.1 interface=en0'] && list_evidence[:evidence_detail].is_a?(Array)

        tests_passed += 1
        puts "✅ Contrat commun : normalisation (additif, idempotent, conventions) : PASS"
      rescue StandardError => e
        tests_failed += 1
        puts "❌ Contrat commun : normalisation : FAIL (#{e.message})"
      end

      # 7. Contrat commun appliqué aux détecteurs (DNS, IPv6, WebRTC, KS, Split, PF, Tor, ports…)
      begin
        base = VPNChecker::Detectors::BaseDetector
        detectors = VPNChecker::Detectors
        infra = VPNChecker::Infrastructure
        check = lambda do |label, res|
          res_problems = base.contract_problems(res)
          raise "#{label} : contrat invalide (#{res_problems.join(', ')})" unless res_problems.empty?
          res
        end

        # DNS
        dns_off = check.call('DNS VPN inactif', detectors::DNSLeakDetector.new.detect(vpn_active: false))
        raise "DNS VPN inactif" unless dns_off[:state] == :not_applicable && dns_off[:leak] == false
        dns_missing = check.call('DNS sans resolver', detectors::DNSLeakDetector.new.detect(vpn_active: true))
        raise "DNS sans resolver pris pour un résultat sûr" unless dns_missing[:state] == :unknown && dns_missing[:detected].nil? && dns_missing[:leak].nil?

        resolver_class = Struct.new(:servers, :status) do
          def dns_servers
            servers
          end

          def prove_dns_paths(list)
            list.map { |address| { ip: address, status: status, interface: 'en0' } }
          end
        end
        dns_leak = check.call('DNS fuite', detectors::DNSLeakDetector.new(dns_resolver: resolver_class.new(['192.168.1.1'], :non_tunnel_path_observed)).detect(vpn_active: true))
        raise "DNS fuite" unless dns_leak[:state] == :detected && dns_leak[:leak] == true && dns_leak[:severity] == :high && dns_leak[:evidence_detail].is_a?(Array)
        dns_unproven = check.call('DNS non prouvé', detectors::DNSLeakDetector.new(dns_resolver: resolver_class.new(['192.168.1.1'], :unknown)).detect(vpn_active: true))
        raise "DNS non prouvé pris pour un résultat sûr" unless dns_unproven[:state] == :unknown && dns_unproven[:detected].nil? && dns_unproven[:leak].nil?
        dns_tunnel = check.call('DNS tunnel', detectors::DNSLeakDetector.new(dns_resolver: resolver_class.new(['10.8.0.1'], :tunnel_path_observed)).detect(vpn_active: true))
        raise "DNS tunnel" unless dns_tunnel[:state] == :ok && dns_tunnel[:leak] == false
        broken_resolver = Object.new
        def broken_resolver.dns_servers
          raise 'boom'
        end
        dns_error = check.call('DNS erreur', detectors::DNSLeakDetector.new(dns_resolver: broken_resolver).detect(vpn_active: true))
        raise "DNS erreur" unless dns_error[:state] == :error && dns_error[:detected].nil? && dns_error[:leak].nil?

        # IPv6
        v6_class = Struct.new(:active, :route, :tunnel) do
          def ipv6_interface_active?
            active
          end

          def vpn_route_override?
            route
          end

          def vpn_ipv6_interface?
            tunnel
          end
        end
        leak_detector = detectors::LeakDetector.new
        v6_none = check.call('IPv6 absent', leak_detector.detect_ipv6_leak(v6_class.new(false, false, false), nil))
        raise "IPv6 absent" unless v6_none[:state] == :ok && v6_none[:leak] == false && v6_none[:active] == false
        v6_unknown = check.call('IPv6 non vérifiable', leak_detector.detect_ipv6_leak(v6_class.new(true, true, false), nil))
        raise "IPv6 non vérifiable pris pour un résultat sûr" unless v6_unknown[:state] == :unknown && v6_unknown[:detected].nil? && v6_unknown[:leak].nil?
        v6_leak = check.call('IPv6 fuite', leak_detector.detect_ipv6_leak(v6_class.new(true, true, false), '2001:db8::1'))
        raise "IPv6 sans interface tunnel : doit rester non vérifiable sans mesure du chemin" unless v6_leak[:state] == :unknown && v6_leak[:leak].nil? && v6_leak[:detected].nil?
        v6_secure = check.call('IPv6 tunnel', leak_detector.detect_ipv6_leak(v6_class.new(true, true, true), '2001:db8::1'))
        raise "IPv6 avec interface tunnel : ne prouve pas le chemin effectif" unless v6_secure[:state] == :unknown && v6_secure[:leak].nil? && v6_secure[:detected].nil?
        v6_outside = check.call('IPv6 hors tunnel', leak_detector.detect_ipv6_leak(v6_class.new(true, false, false), '2001:db8::1'))
        raise "IPv6 sans route VPN : doit rester non vérifiable sans mesure du chemin" unless v6_outside[:state] == :unknown && v6_outside[:leak].nil? && v6_outside[:detected].nil?

        # WebRTC
        webrtc = check.call('WebRTC', detectors::WebRTCLeakDetector.new.detect)
        raise "WebRTC doit rester non testé" unless webrtc[:state] == :unknown && webrtc[:detected].nil? && webrtc[:leak].nil?

        # Kill Switch : erreur interne, et non-applicable avec VPN inactif
        ks_error = check.call('KS erreur', detectors::KillSwitchDetector.new(snapshot: Object.new).detect(vpn_active: true))
        raise "KS erreur" unless ks_error[:state] == :error && ks_error[:broken] == false && ks_error[:status].to_s.include?('Non vérifiable')
        ks_fixture = infra::RouteSnapshot.new("Routing tables\nInternet:\nDestination        Gateway            Flags             Netif\ndefault            192.168.1.1        UGScg             en0\n")
        ks_inactive = check.call('KS VPN inactif', detectors::KillSwitchDetector.new(snapshot: Struct.new(:routing_table).new(ks_fixture)).detect(vpn_active: false))
        raise "KS VPN inactif" unless ks_inactive[:state] == :not_applicable && ks_inactive[:broken] == false

        # Split Tunnel : contrat respecté ; écart sémantique connu signalé, non masqué
        split_noclue = check.call('Split sans indice', detectors::SplitTunnelDetector.new(snapshot: Struct.new(:routes).new(['0/1 10.8.0.1 UGSc utun4'])).detect(vpn_active: true))
        raise "Split sans indice" unless split_noclue[:state] == :unknown && split_noclue[:leak].nil?
        base.contract_warnings(split_noclue).each { |warning| puts "ℹ️  Écart connu (hors périmètre de ce lot) : #{warning}" }

        # VPN
        vpn_class = Struct.new(:vpn_interfaces, :ps_procs, :route) do
          def vpn_route_override?
            route
          end
        end
        vpn_on = check.call('VPN actif', detectors::VPNDetector.new(snapshot: vpn_class.new(['utun4'], [], true)).detect)
        raise "VPN actif" unless vpn_on[:state] == :detected && vpn_on[:active] == true && vpn_on[:detected] == true && vpn_on[:evidence_detail].is_a?(Hash)
        vpn_off = check.call('VPN inactif', detectors::VPNDetector.new(snapshot: vpn_class.new([], [], false)).detect)
        raise "VPN inactif" unless vpn_off[:state] == :ok && vpn_off[:active] == false && vpn_off[:detected] == false

        # DNS chiffré
        enc_class = Struct.new(:ps_procs, :netstat_snap)
        enc_unknown = check.call('DNS chiffré inconnu', detectors::EncryptedDNSDetector.new(snapshot: enc_class.new([], infra::NetstatSnapshot.new(''))).detect)
        raise "DNS chiffré inconnu" unless enc_unknown[:state] == :unknown && enc_unknown[:encrypted].nil? && enc_unknown[:detected].nil?
        enc_found = check.call('DNS chiffré observé', detectors::EncryptedDNSDetector.new(snapshot: enc_class.new(['cloudflared'], infra::NetstatSnapshot.new(''))).detect)
        raise "DNS chiffré observé" unless enc_found[:state] == :detected && enc_found[:encrypted] == true && enc_found[:detected] == true

        # Ports : API historique (Array) conservée + contrat additif
        ports_class = Struct.new(:netstat_snap)
        header = "Active Internet connections\nProto Recv-Q Send-Q  Local Address          Foreign Address        (state)\n"
        ports_unknown = check.call('Ports indisponibles', detectors::OpenPortsDetector.new(snapshot: ports_class.new(infra::NetstatSnapshot.new(''))).detect_result)
        raise "Ports indisponibles pris pour « aucun port »" unless ports_unknown[:state] == :unknown && ports_unknown[:ports] == [] && ports_unknown[:detected].nil?
        ports_none = check.call('Ports aucun', detectors::OpenPortsDetector.new(snapshot: ports_class.new(infra::NetstatSnapshot.new(header + "tcp4       0      0  *.443                  *.*                    LISTEN\n"))).detect_result)
        raise "Ports aucun" unless ports_none[:state] == :ok && ports_none[:detected] == false
        ports_found_detector = detectors::OpenPortsDetector.new(snapshot: ports_class.new(infra::NetstatSnapshot.new(header + "tcp4       0      0  *.8080                 *.*                    LISTEN\n")))
        ports_found = check.call('Ports présents', ports_found_detector.detect_result)
        raise "Ports présents" unless ports_found[:state] == :detected && ports_found[:ports].size == 1
        raise "API detect (Array) modifiée" unless ports_found_detector.detect.is_a?(Array)

        # Tor : liste des nœuds de sortie indisponible ≠ absence prouvée
        tor_class = Class.new(detectors::TorDetector) do
          attr_accessor :exits

          def test_socks_proxy
            false
          end

          def tor_process_running?
            false
          end

          def exit_node_list
            @exits || Set.new
          end
        end
        tor_detector = tor_class.new
        tor_no_ip = check.call('Tor sans IP', tor_detector.detect(ip: nil))
        raise "Tor sans IP" unless tor_no_ip[:state] == :unknown && tor_no_ip[:active] == false && tor_no_ip[:detected].nil?
        tor_no_list = check.call('Tor sans liste', tor_detector.detect(ip: '203.0.113.9'))
        raise "Tor : liste indisponible prise pour une absence prouvée" unless tor_no_list[:state] == :unknown && tor_no_list[:active] == false && tor_no_list[:detected].nil?
        tor_detector.exits = Set.new(['203.0.113.9'])
        tor_hit = check.call('Tor nœud de sortie', tor_detector.detect(ip: '203.0.113.9'))
        raise "Tor nœud de sortie" unless tor_hit[:state] == :detected && tor_hit[:active] == true && tor_hit[:confidence] == 90
        tor_detector.exits = Set.new(['198.51.100.7'])
        tor_miss = check.call('Tor absent', tor_detector.detect(ip: '203.0.113.9'))
        raise "Tor absent" unless tor_miss[:state] == :ok && tor_miss[:active] == false && tor_miss[:detected] == false

        # Provider
        provider_detector = detectors::ProviderDetector.new
        provider_match = check.call('Provider reconnu', provider_detector.detect(geo_info: { org: 'Mullvad VPN', asn: 'AS202298' }, ip: '185.213.154.10'))
        raise "Provider reconnu" unless provider_match[:state] == :detected && provider_match[:provider] == 'Mullvad'
        provider_unknown = check.call('Provider sans IP', provider_detector.detect(ip: nil))
        raise "Provider sans IP" unless provider_unknown[:state] == :unknown && provider_unknown[:detected].nil?
        check.call('Provider non reconnu', provider_detector.detect(geo_info: { org: 'Example Telecom', asn: 'AS64500' }, ip: '203.0.113.5'))

        # PF : logique pure, sans pfctl
        firewall = infra::FirewallChecker
        raise "API historique rules_ok? absente" unless firewall.respond_to?(:rules_ok?)
        command_ok = lambda do |out|
          { success: true, stdout: out, stderr: '' }
        end
        command_failed = { success: false, stdout: '', stderr: 'Permission denied' }
        never_called = lambda do
          raise 'ne doit pas être appelé'
        end
        rules_provider = lambda do |text|
          lambda do
            { success: true, stdout: text, stderr: '' }
          end
        end
        ifaces_provider = lambda do |text|
          lambda do
            text
          end
        end
        pf_denied = check.call('PF refusé', firewall.evaluate(command_failed, never_called, never_called))
        raise "PF refusé" unless pf_denied[:firewall_status] == :unauthorized && pf_denied[:state] == :unknown && pf_denied[:detected].nil?
        pf_off = check.call('PF désactivé', firewall.evaluate(command_ok.call("Status: Disabled\n"), never_called, never_called))
        raise "PF désactivé" unless pf_off[:firewall_status] == false && pf_off[:state] == :warning && pf_off[:detected] == false
        pf_no_tunnel = check.call('PF sans tunnel', firewall.evaluate(command_ok.call("Status: Enabled\n"), rules_provider.call(''), ifaces_provider.call("lo0 en0\n")))
        raise "PF sans tunnel" unless pf_no_tunnel[:firewall_status] == false && pf_no_tunnel[:state] == :not_applicable
        pf_rule = check.call('PF règle présente', firewall.evaluate(command_ok.call("Status: Enabled\n"), rules_provider.call("block drop out quick on ! utun4 all\n"), ifaces_provider.call("lo0 en0 utun4\n")))
        raise "PF règle présente sans preuve de protection" unless pf_rule[:firewall_status] == true && pf_rule[:state] == :unknown && pf_rule[:detected] == true && pf_rule[:unknown] == true
        raise "PF règle présente : libellé non affirmatif" unless renderer.firewall_label(pf_rule[:firewall_status]) == '🟡 Règle PF détectée (protection non validée)' 
        pf_no_rule = check.call('PF sans règle', firewall.evaluate(command_ok.call("Status: Enabled\n"), rules_provider.call("pass all\n"), ifaces_provider.call("lo0 en0 utun4\n")))
        raise "PF sans règle" unless pf_no_rule[:firewall_status] == false && pf_no_rule[:state] == :warning

        tests_passed += 1
        puts "✅ Contrat commun : détecteurs (DNS, IPv6, WebRTC, KS, Split, VPN, Tor, PF, ports) : PASS"
      rescue StandardError => e
        tests_failed += 1
        puts "❌ Contrat commun : détecteurs : FAIL (#{e.message})"
      end

      family.call('Rendu xbar (menu, preuves, délais)')

      # 8. Lot 2 : portée d'écoute des ports, sous-menus de preuves, type d'infrastructure
      begin
        infra = VPNChecker::Infrastructure
        renderer = VPNChecker::Renderers::XbarRenderer

        # 8a. Portée d'écoute ; un port en loopback ET sur toutes les interfaces est « all ».
        netstat_lines = [
          'tcp4       0      0  *.445                  *.*                    LISTEN',
          'tcp4       0      0  127.0.0.1.5037         *.*                    LISTEN',
          'tcp6       0      0  ::1.8081               *.*                    LISTEN',
          'tcp4       0      0  192.168.1.20.7000      *.*                    LISTEN',
          'tcp4       0      0  127.0.0.1.9000         *.*                    LISTEN',
          'tcp46      0      0  *.9000                 *.*                    LISTEN',
          'tcp4       0      0  *.443                  *.*                    LISTEN'
        ]
        scoped = infra::NetstatSnapshot.new(netstat_lines.join("\n") + "\n")
        scopes = scoped.open_ports.map { |entry| [entry[:port], entry[:bind]] }.to_h
        expected_scopes = { 445 => :all, 5037 => :loopback, 8081 => :loopback, 7000 => :interface, 9000 => :all }
        raise "Portée d'écoute incorrecte : #{scopes.inspect}" unless scopes == expected_scopes
        raise "Clé historique :command modifiée" unless scoped.open_ports.all? { |entry| entry[:command] == 'LISTEN' }
        raise "Port ignoré (443) listé" if scopes.key?(443)

        # 8b. Sous-menus : assainis, plafonnés, vides si rien à montrer.
        injected = renderer.detail_menu_lines({ reason: "raison | bash=/bin/sh\nsuite", evidence: ['route a | param1=x', 'b'] })
        raise "Injection xbar possible dans un sous-menu" if injected.any? { |line| line.include?('|') || line.include?("\n") }
        raise "Sous-menu mal formé" unless injected.size == 3 && injected.all? { |line| line.start_with?('-- ') } && injected.first.start_with?('-- ℹ️ ')
        capped = renderer.detail_menu_lines({ evidence: (1..15).map { |n| "ligne #{n}" } }, 10)
        raise "Plafond du sous-menu incorrect" unless capped.size == 11 && capped.last == '-- … +5 autre(s)'
        raise "Sous-menu non vide sans données" unless renderer.detail_menu_lines(nil) == [] && renderer.detail_menu_lines({}) == [] && renderer.detail_menu_lines({ evidence: [] }) == []
        dns_menu = renderer.detail_menu_lines({ reason: 'r', evidence: ['x'], evidence_detail: [{ ip: '127.0.0.1', interface: 'lo0', status: :local_resolver_observed }] })
        raise "Preuves DNS mal formatées" unless dns_menu.include?('-- 127.0.0.1 (DNSCrypt / Proxy Local) via lo0 : relais local (amont non vérifié)')

        # 8c. Type d'infrastructure : un type inconnu n'est plus présenté comme « Cloud / VPN » ni « Résidentiel ».
        provider_detector = VPNChecker::Detectors::ProviderDetector.new
        hosting = provider_detector.detect(geo_info: { org: 'Worldstream B.V.', asn: 'AS49981', type: :unknown }, ip: '185.183.33.14')
        raise "Hébergeur non classé hosting" unless hosting[:type] == :hosting
        residential = provider_detector.detect(geo_info: { org: 'Orange S.A.', asn: 'AS3215', type: :unknown }, ip: '203.0.113.5')
        raise "ASN résidentiel non classé residential" unless residential[:type] == :residential
        indeterminate = provider_detector.detect(geo_info: { org: 'Example Telecom', asn: 'AS64500', type: :unknown }, ip: '203.0.113.6')
        raise "Type inconnu présenté à tort comme connu" unless indeterminate[:type] == :unknown
        declared = provider_detector.detect(geo_info: { org: 'Example Telecom', asn: 'AS64500', type: 'hosting' }, ip: '203.0.113.6')
        raise "Type déclaré par l'API ignoré" unless declared[:type] == :hosting
        ignored = provider_detector.detect(geo_info: { org: 'Example Telecom', asn: 'AS64500', type: 'isp' }, ip: '203.0.113.6')
        raise "Type API hors énumération pris tel quel" unless ignored[:type] == :unknown
        no_ip = provider_detector.detect(ip: nil)
        raise "IP absente : type non inconnu" unless no_ip[:type] == :unknown
        raise "Libellé « hosting »" unless renderer.infrastructure_label(:hosting) == 'Cloud / VPN'
        raise "Libellé « residential »" unless renderer.infrastructure_label(:residential) == 'Résidentiel'
        raise "Libellé nil/unknown (nil == nil ne doit plus donner Cloud / VPN)" unless renderer.infrastructure_label(nil) == 'Indéterminé' && renderer.infrastructure_label(:unknown) == 'Indéterminé'

        tests_passed += 1
        puts "✅ Lot 2 : ports (portée), sous-menus de preuves, type d'infrastructure : PASS"
      rescue StandardError => e
        tests_failed += 1
        puts "❌ Lot 2 : ports, sous-menus, infrastructure : FAIL (#{e.message})"
      end

      # 9. Lot 3 : IP jamais périmée, preuves DNS complètes, ellipse, processus des ports, bandeau
      begin
        infra = VPNChecker::Infrastructure
        detectors = VPNChecker::Detectors
        renderer = VPNChecker::Renderers::XbarRenderer

        # 9a. IP et géoloc : aucun repli sur l'état mémorisé.
        lookup_class = Class.new(VPNChecker::Intelligence::IPLookupService) do
          def fetch_fastest(_apis, _type)
            nil
          end
        end
        ips = lookup_class.new(http_client: Object.new).fetch_public_ips
        raise "IP mémorisée présentée comme actuelle" unless ips[:v4].nil? && ips[:v6].nil?
        geo_class = Class.new(VPNChecker::Intelligence::GeoLookupService) do
          def fetch_ipwhois(_ip)
            {}
          end

          def fetch_ipapi(_ip)
            {}
          end
        end
        stale_geo = geo_class.new(nil, http_client: Object.new).geo('203.0.113.9')
        raise "Géoloc mémorisée présentée comme actuelle" unless stale_geo[:country].nil? && stale_geo[:org].nil? && stale_geo[:country_code].nil?

        # 9b. Bandeau : jamais vert ni drapeau sans IP/pays mesurés.
        raise "Bandeau VPN connu" unless renderer.header_style(is_denied: false, is_allowed: true, vpn_active: true, country_code: 'NL', ip_known: true) == ['🔐 🇳🇱', '#006400']
        unknown_vpn = renderer.header_style(is_denied: false, is_allowed: true, vpn_active: true, country_code: 'XX', ip_known: false)
        raise "Bandeau VPN sans IP vérifiée" unless unknown_vpn == ['🔐 ❓', '#FF8C00']
        raise "Bandeau sans VPN ni IP" unless renderer.header_style(is_denied: false, is_allowed: false, vpn_active: false, country_code: 'XX', ip_known: false) == ['🌐 ❓', '#888888']
        raise "Bandeau pays interdit" unless renderer.header_style(is_denied: true, is_allowed: false, vpn_active: true, country_code: 'FR', ip_known: true) == ['🚨', '#FF0000']

        # 9c. Ellipse : une phrase coupée se termine par « … ».
        clipped = renderer.clip('x' * 500, 320)
        raise "Ellipse absente" unless clipped.length == 320 && clipped.end_with?('…')
        raise "Texte court modifié" unless renderer.clip('court', 320) == 'court'

        # 9c-bis. Wrap : une raison longue devient plusieurs lignes lisibles, sans ellipse.
        long_reason = 'Des routes hôte publiques via une interface physique ont été observées ; elles peuvent être des exceptions nécessaires au VPN. La fuite doit être confirmée en les corrélant aux endpoints du tunnel et aux routes effectives.'
        wrapped = renderer.detail_menu_lines({ reason: long_reason, evidence: [] }, 12, evidence: false)
        raise "Wrap : première ligne" unless wrapped.first.start_with?('-- ℹ️ Des routes')
        raise "Wrap : lignes trop longues ou coupées" unless wrapped.size > 1 && wrapped.all? { |line| line.length <= 96 } && wrapped.none? { |line| line.end_with?('…') }
        
        # 9d. DNS : toutes les preuves, décompte via le tunnel, libellés lisibles.
        mixed_resolver = Class.new do
          def dns_servers
            ['127.0.0.1', '10.96.0.1', '1.1.1.1', '9.9.9.9']
          end

          def prove_dns_paths(list)
            list.map do |address|
              local = address == '127.0.0.1'
              {
                ip: address, interface: local ? 'lo0' : 'utun4', proven_secure: !local,
                status: local ? :local_resolver_observed : :secure_path_observed, reason: 'fixture'
              }
            end
          end
        end
        dns_mixed = detectors::DNSLeakDetector.new(dns_resolver: mixed_resolver.new).detect(vpn_active: true)
        raise "DNS mixte : état" unless dns_mixed[:state] == :unknown && dns_mixed[:leak].nil? && dns_mixed[:detected].nil?
                # 3 distants via tunnel + 1 relais local : fraction compte les distants
        # (3/3), le relais ne plombe plus (ancien 3/4).
                dns_menu_lines = renderer.detail_menu_lines(dns_mixed)
        raise "DNS mixte : sous-menu" unless dns_menu_lines.include?('-- 10.96.0.1 (ProtonVPN) via utun4 : via le tunnel') && dns_menu_lines.include?('-- 127.0.0.1 (DNSCrypt / Proxy Local) via lo0 : relais local (amont non vérifié)')
raise "DNS mixte : preuves incomplètes" unless dns_mixed[:evidence_detail].size == 4 && dns_mixed[:message].include?('3/3') && dns_mixed[:message].include?('Relais DNS local actif')
        raise "DNS mixte : le relais ne doit pas gonfler le dénominateur" if dns_mixed[:message].include?('/4')
        local_only_resolver = Class.new do
          def dns_servers
            ['127.0.0.1']
          end

          def prove_dns_paths(list)
            list.map do |address|
              { ip: address, interface: 'lo0', proven_secure: false, status: :local_resolver_observed, reason: 'fixture' }
            end
          end
        end
        dns_local_only = detectors::DNSLeakDetector.new(dns_resolver: local_only_resolver.new).detect(vpn_active: true)
        raise "DNS relais seul : état" unless dns_local_only[:state] == :unknown && dns_local_only[:leak].nil?
        raise "DNS relais seul : message attendu sans fraction 0/0" unless dns_local_only[:message].include?('aucun serveur distant observé') && !dns_local_only[:message].include?('0/0')
        raise "DNS mixte : sous-menu" unless dns_menu_lines.include?('-- 10.96.0.1 (ProtonVPN) via utun4 : via le tunnel') && dns_menu_lines.include?('-- 127.0.0.1 (DNSCrypt / Proxy Local) via lo0 : relais local (amont non vérifié)')

        # 9e. Processus des ports : détection de colonne, nettoyage, échec sans effet.
        netstat_v = [
          'Active Internet connections (including servers)',
          'Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)      rhiwat shiwat    pid   epid state    options',
          'tcp4       0      0  *.445                  *.*                    LISTEN       131072 131072    142      0 0x0100 0x00000106',
          'tcp4       0      0  127.0.0.1.5037         *.*                    LISTEN       131072 131072   9001      0 0x0100 0x00000106',
          'tcp4       0      0  10.0.0.5.52000         93.184.216.34.443      ESTABLISHED  131072 131072   9002      0 0x0102 0x00000008'
        ].join("\n") + "\n"
        listeners = infra::PortProcessResolver.parse_listeners(netstat_v)
        raise "Colonne pid mal lue" unless listeners[445] == { pid: 142, name: nil } && listeners[5037] == { pid: 9001, name: nil } && !listeners.key?(52000)
        netstat_named = [
          'Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)      rhiwat shiwat process:pid   state    options',
          'tcp4       0      0  *.88                   *.*                    LISTEN       131072 131072 kdc:77       0x0100 0x00000106'
        ].join("\n") + "\n"
        raise "Colonne process:pid mal lue" unless infra::PortProcessResolver.parse_listeners(netstat_named)[88] == { pid: 77, name: 'kdc' }
        raise "Sans en-tête, rien ne doit être deviné" unless infra::PortProcessResolver.parse_listeners("tcp4 0 0 *.445 *.* LISTEN\n") == {}
        raise "parse_ps" unless infra::PortProcessResolver.parse_ps("  142 /usr/sbin/smbd\n 9001 /usr/local/bin/adb\n") == { 142 => 'smbd', 9001 => 'adb' }

        ports_in = [
          { command: 'LISTEN', port: 445, bind: :all, address: '*.445' },
          { command: 'LISTEN', port: 5037, bind: :loopback, address: '127.0.0.1.5037' },
          { command: 'LISTEN', port: 9999, bind: :all, address: '*.9999' }
        ]
        netstat_ok = lambda do
          { success: true, stdout: netstat_v, stderr: '' }
        end
        ps_ok = lambda do |pids|
          raise "pids inattendus : #{pids.inspect}" unless pids.sort == [142, 9001]
          { success: true, stdout: "  142 /usr/sbin/smbd\n 9001 /usr/local/bin/adb\n", stderr: '' }
        end
        enriched = infra::PortProcessResolver.enrich(ports_in, netstat_runner: netstat_ok, ps_runner: ps_ok)
        raise "Processus non attribués" unless enriched[0][:process] == 'smbd' && enriched[1][:process] == 'adb' && !enriched[2].key?(:process)
        raise "Clés historiques modifiées" unless enriched.all? { |entry| entry[:command] == 'LISTEN' && entry.key?(:bind) }
        netstat_failed = lambda do
          { success: false, stdout: '', stderr: 'échec' }
        end
        raise "Échec netstat : liste modifiée" unless infra::PortProcessResolver.enrich(ports_in, netstat_runner: netstat_failed, ps_runner: ps_ok) == ports_in
        netstat_boom = lambda do
          raise 'boom'
        end
        raise "Exception : liste modifiée" unless infra::PortProcessResolver.enrich(ports_in, netstat_runner: netstat_boom, ps_runner: ps_ok) == ports_in
        raise "Liste vide" unless infra::PortProcessResolver.enrich([], netstat_runner: netstat_boom) == []

        tests_passed += 1
        puts "✅ Lot 3 : IP non périmée, bandeau, ellipse, preuves DNS, processus des ports : PASS"
      rescue StandardError => e
        tests_failed += 1
        puts "❌ Lot 3 : IP non périmée, bandeau, DNS, processus : FAIL (#{e.message})"
      end

      # 10. Lot 4 : menu épuré (PF dans Kill Switch, DNS fusionné), ps fiabilisé
      begin
        infra = VPNChecker::Infrastructure
        detectors = VPNChecker::Detectors
        renderer = VPNChecker::Renderers::XbarRenderer

        # 10a. `ps` indisponible ≠ « aucun processus » ; une preuve positive l'emporte.
        snapshot_class = Struct.new(:ps_procs, :netstat_snap, :ps_available)
        empty_netstat = infra::NetstatSnapshot.new('')
        ps_down = detectors::EncryptedDNSDetector.new(snapshot: snapshot_class.new([], empty_netstat, false)).detect
        raise "ps indisponible : état" unless ps_down[:state] == :unknown && ps_down[:process_list_unavailable] == true && ps_down[:message].include?('liste des processus')
        ps_up = detectors::EncryptedDNSDetector.new(snapshot: snapshot_class.new([], empty_netstat, true)).detect
        raise "ps disponible sans relais : état" unless ps_up[:state] == :unknown && !ps_up.key?(:process_list_unavailable) && ps_up[:message].include?('Aucun chiffrement DNS')
        ps_found = detectors::EncryptedDNSDetector.new(snapshot: snapshot_class.new(['dnscrypt-proxy'], empty_netstat, false)).detect
        raise "preuve positive ignorée" unless ps_found[:state] == :detected && ps_found[:encrypted] == true

        # 10b. Kill Switch : PF dans le sous-menu, preuves brutes seulement en debug.
        ks_like = { reason: 'Une route physique existe.', evidence: ['physical_gateway: 192.168.1.1', 'vpn_active: true'], state: :unknown, status: '🟡 Non vérifiable' }
        ks_lines = renderer.ks_menu_lines(ks_like, :unauthorized, nil, false)
        raise "Preuves brutes affichées hors debug" if ks_lines.any? { |line| line.include?('physical_gateway') || line.include?('vpn_active') }
        raise "Sous-menu Kill Switch" unless ks_lines.size == 2 && ks_lines.last == '-- 🛡️ Pare-feu PF : non vérifiable sans droits root'
        raise "Preuves brutes absentes en debug" unless renderer.ks_menu_lines(ks_like, :unauthorized, nil, true).any? { |line| line.include?('physical_gateway') }
        raise "Titre Kill Switch" unless renderer.ks_title(ks_like, :unauthorized) == '🟡 Non vérifiable — PF illisible sans root'
        raise "Titre Kill Switch sans PF refusé" unless renderer.ks_title(ks_like, true) == '🟡 Non vérifiable'
        raise "PF inconnu : ligne attendue nulle" unless renderer.pf_menu_line(nil, nil).nil?
        raise "PF vérifié" unless renderer.pf_menu_line(true, { reason: 'Une règle PF présente.' }) == '-- 🛡️ Pare-feu PF : Une règle PF présente.'
        raise "PF désactivé" unless renderer.pf_menu_line(false, nil) == '-- 🛡️ Pare-feu PF : aucune protection PF observée'

        # 10c. DNS : pas de doublon avec le titre, noms indicatifs, alerte « configuration mixte ».
        quad9_name = "(#{renderer.strip_leading_symbols(VPNChecker::DNS_PROVIDERS.fetch('9.9.9.9'))})"
        servers = ['127.0.0.1', '10.96.0.1', '1.1.1.1', '9.9.9.9']
        dns_detail = servers.map do |address|
          local = address == '127.0.0.1'
          { ip: address, interface: local ? 'lo0' : 'utun4', status: local ? :local_resolver_observed : :secure_path_observed }
        end
        dns_lines = renderer.dns_menu_lines({ reason: 'doublon du titre', evidence: [], evidence_detail: dns_detail }, ['🔐 liste ignorée'])
        raise "Titre répété ou liste redondante" if dns_lines.any? { |line| line.include?('doublon du titre') || line.include?('liste ignorée') }
        raise "Sous-menu DNS" unless dns_lines.size == 5 && dns_lines.last.include?('Configuration DNS mixte') && dns_lines.last.include?('2 résolveur(s) public(s)')
        raise "Nom indicatif absent" unless dns_lines.include?("-- 9.9.9.9 #{quad9_name} via utun4 : via le tunnel")
        public_only = servers.reject { |address| address == '127.0.0.1' }.map { |address| { ip: address, interface: 'utun4', status: :secure_path_observed } }
        raise "Alerte mixte sans résolveur local" if renderer.dns_menu_lines({ evidence_detail: public_only }).any? { |line| line.include?('mixte') }
        fallback_lines = renderer.dns_menu_lines({ evidence: [] }, ['🔐 ProtonVPN (10.96.0.1)', '🌐 9.9.9.9'])
        raise "Liste de repli" unless fallback_lines == ['-- ProtonVPN (10.96.0.1)', '-- 9.9.9.9']
        raise "Aucun serveur" unless renderer.dns_menu_lines(nil, []) == ['-- Aucun serveur DNS détecté']
        raise "Pictogrammes de tête" unless renderer.strip_leading_symbols('☁️ Cloudflare') == 'Cloudflare'
        raise "IP publique" unless renderer.public_dns_ip?('9.9.9.9') && !renderer.public_dns_ip?('10.96.0.1') && !renderer.public_dns_ip?('127.0.0.1')

        tests_passed += 1
        puts "✅ Lot 4 : menu épuré (PF dans Kill Switch, DNS fusionné), ps fiabilisé : PASS"
      rescue StandardError => e
        tests_failed += 1
        puts "❌ Lot 4 : menu épuré, ps : FAIL (#{e.message})"
      end

      # 11. Correctif 4.1 : un délai dépassé ne masque pas la liste DNS ni ne pollue les sous-menus
      begin
        renderer = VPNChecker::Renderers::XbarRenderer
        configured = ['🔐 ProtonVPN (10.96.0.1)']

        timed_out_dns = renderer.dns_menu_lines({ timed_out: true, evidence: ['timeout'], reason: 'Délai dépassé' }, configured)
        expected_lines = ['-- ℹ️ Preuves DNS non collectées (délai dépassé) ; serveurs configurés :', '-- ProtonVPN (10.96.0.1)']
        raise "Liste DNS perdue après un délai dépassé : #{timed_out_dns.inspect}" unless timed_out_dns == expected_lines
        raise "« timeout » brut affiché dans le sous-menu DNS" if timed_out_dns.include?('-- timeout')

        timeout_menu = renderer.detail_menu_lines({ timed_out: true, reason: 'Délai dépassé', evidence: ['timeout'] })
        raise "Sous-menu en délai dépassé : raison seule attendue" unless timeout_menu.size == 1 && timeout_menu.first.start_with?('-- ℹ️ ')

        non_dns_evidence = renderer.dns_menu_lines({ evidence: ['autre preuve'] }, configured)
        raise "Preuve non DNS : la liste configurée doit primer" unless non_dns_evidence == ['-- ProtonVPN (10.96.0.1)']

        deadline = VPNChecker::Config::THREADS_DEADLINE
        raise "Délai global incohérent" unless deadline >= VPNChecker::Config::TIMEOUT_FAST * 2 && deadline < VPNChecker::Config::MAX_TOTAL_TIMEOUT / 2.0

        tests_passed += 1
        puts "✅ Correctif 4.1 : liste DNS conservée, « timeout » masqué, délai global : PASS"
      rescue StandardError => e
        tests_failed += 1
        puts "❌ Correctif 4.1 : FAIL (#{e.message})"
      end

      family.call('Score & pare-feu')
      # 12. Lot 5 : score avec couverture ; un état inconnu n'est ni une réussite ni un échec
      begin
        score = VPNChecker::Intelligence::SecurityScore
        renderer = VPNChecker::Renderers::XbarRenderer
        base_ctx = {
          ip_ok: true,
          vpn: { active: true, route_based: true },
          dns_leak: { leak: nil, state: :unknown },
          ipv6: { leak: false, state: :ok },
          ks: { state: :unknown, status: '🟡 Non vérifiable', broken: false },
          dns_encrypted: { encrypted: true, state: :detected }
        }

        candidate = base_ctx.merge(split_tunnel: { state: :unknown, detected: true, leak: nil })
        raise "Split à vérifier : score attendu 90" unless score.calculate(candidate) == 90
        raise "DNS observé mais non vérifié ne doit pas compter : couverture attendue 2/6" unless score.coverage(candidate) == [2, 6]

        no_clue = base_ctx.merge(split_tunnel: { state: :unknown, detected: false, leak: nil })
        raise "Split sans indice : ne doit plus compter comme réussite" unless score.calculate(no_clue) == 90 && score.coverage(no_clue) == [2, 6]

        detected = base_ctx.merge(split_tunnel: { state: :detected, detected: true, leak: true })
        raise "Split détecté : échec franc attendu" unless score.calculate(detected) == 65 && score.coverage(detected) == [3, 6]

        verified_dns = candidate.merge(dns_encrypted: { encrypted: true, verified: true, state: :detected })
        raise "DNS explicitement vérifié doit compter dans le score" unless score.coverage(verified_dns) == [3, 6]

        legacy_split = base_ctx.merge(split_tunnel: { detected: true })
        raise "Ancien format sans state : comportement prudent attendu" unless score.calculate(legacy_split) == 65 && score.coverage(legacy_split) == [3, 6]

        verified = base_ctx.merge(split_tunnel: { state: :ok, detected: false, leak: false })
        raise "Split vérifié sans indice" unless score.calculate(verified) == 90 && score.coverage(verified) == [3, 6]

        # v5.9.7 : route active non retrouvée -> Split UNKNOWN avant le score,
        # verdict vert interdit.
        split_25 = { state: :ok, leak: false, detected: false, declared_count: 25,
                     confidence: 80, reason: '25 routes corrélées.', message: '🟢 couvert' }
        vpnb_26 = { state: :detected, active_route_count: 26 }
        reconciled = VPNChecker::Application.reconcile_split_tunnel(split_25, vpnb_26)
        raise "25/26 doit rétrograder Split en UNKNOWN" unless reconciled[:state] == :unknown && reconciled[:leak].nil? && reconciled[:detected] == true
        raise "Ratio 25/26 absent du diagnostic" unless reconciled[:message].include?('25/26') && reconciled[:reason].include?('1 route(s)')
        split_lines = renderer.split_menu_lines(reconciled)
        raise "Le sous-menu ne doit plus annoncer 'Aucun écart'" if split_lines.any? { |line| line.include?('Aucun écart') }
        reconciled_ctx = base_ctx.merge(split_tunnel: reconciled)
        raise "Split non réconcilié ne doit pas compter comme réussite" unless score.coverage(reconciled_ctx) == [2, 6]
        unchanged = VPNChecker::Application.reconcile_split_tunnel(split_25, { state: :detected, active_route_count: 25 })
        raise "Égalité 25/25 doit conserver le verdict" unless unchanged[:state] == :ok && unchanged[:leak] == false
        no_meta = VPNChecker::Application.reconcile_split_tunnel(split_25, { state: :unknown })
        raise "Métadonnées absentes : résultat initial préservé" unless no_meta.equal?(split_25)

        raise "VPN inactif : score 25 et pas de couverture" unless score.calculate(base_ctx.merge(vpn: { active: false })) == 25 && score.coverage(base_ctx.merge(vpn: { active: false })).nil?
        raise "IP inconnue : ni score ni couverture" unless score.calculate(base_ctx.merge(ip_ok: false)).nil? && score.coverage(base_ctx.merge(ip_ok: false)).nil?
        all_unknown = { ip_ok: true, vpn: { active: true } }
        raise "Tout inconnu : 50 et couverture 0/6" unless score.calculate(all_unknown) == 50 && score.coverage(all_unknown) == [0, 6]

        raise "Libellé partiel" unless renderer.score_label(90, [2, 6]) == '90% • partiel (2/6 contrôles vérifiés)'
        raise "Libellé complet" unless renderer.score_label(90, [6, 6]) == '90%'
        raise "Libellé sans score" unless renderer.score_label(nil, [3, 6]) == 'N/D'
        raise "Libellé sans couverture" unless renderer.score_label(25, nil) == '25%'
        raise "Libellé 0/6" unless renderer.score_label(50, [0, 6]) == '50% • partiel (0/6 contrôles vérifiés)'

        tests_passed += 1
        puts "✅ Lot 5 : score avec couverture, split_ok? sensible à state : PASS"
      rescue StandardError => e
        tests_failed += 1
        puts "❌ Lot 5 : score avec couverture : FAIL (#{e.message})"
      end

      # 13. Lot 5 : pare-feu applicatif macOS (lecture seule)
      begin
        base = VPNChecker::Detectors::BaseDetector
        detector = VPNChecker::Detectors::AppFirewallDetector.new
        renderer = VPNChecker::Renderers::XbarRenderer
        outputs = {
          '--getglobalstate' => "Firewall is enabled. (State = 1)\n",
          '--getstealthmode' => "Firewall stealth mode is on\n",
          '--getblockall' => "Firewall has block all state set to disabled.\n"
        }
        runner = lambda do |flag|
          { success: true, stdout: outputs.fetch(flag), stderr: '' }
        end

        on = detector.detect(runner: runner)
        problems = base.contract_problems(on)
        raise "Contrat invalide : #{problems.join(', ')}" unless problems.empty?
        raise "Pare-feu activé : champs" unless on[:state] == :ok && on[:enabled] == true && on[:stealth] == true && on[:block_all] == false && on[:message] == '🟢 Activé'
        raise "Réglages « logiciels signés » : ne doivent plus être lus" if on.key?(:allow_builtin_signed) || on.key?(:allow_downloaded_signed)
        raise "Pare-feu activé : preuves" unless on[:evidence].size == 2 && on[:evidence].include?('blocage de toutes les connexions entrantes : désactivé')
        raise "Ligne ports (activé)" unless renderer.app_firewall_ports_line(on) == '-- 🛡️ Pare-feu applicatif : activé • mode furtif (filtre les connexions entrantes par application)'
        menu_on = renderer.detail_menu_lines(on)
        # Raison allégée (v5.8.5) : 1 raison + 2 preuves = 3 ; assertion structurelle.
        raise "Sous-menu : raison + 2 preuves" unless menu_on.size == 3 && menu_on.first.start_with?('-- ℹ️ ') && menu_on.last(2).all? { |line| line.start_with?('-- ') }

        off_runner = lambda do |flag|
          text = flag == '--getglobalstate' ? "Firewall is disabled. (State = 0)\n" : outputs.fetch(flag)
          { success: true, stdout: text, stderr: '' }
        end
        off = detector.detect(runner: off_runner)
        raise "Pare-feu désactivé" unless off[:state] == :warning && off[:enabled] == false && off[:detected] == false && off[:message] == '🔴 Désactivé'
        raise "Ligne ports (désactivé)" unless renderer.app_firewall_ports_line(off) == '-- 🛡️ Pare-feu applicatif : DÉSACTIVÉ (aucun filtre applicatif sur ces ports)'

        failing_runner = lambda do |_flag|
          { success: false, stdout: '', stderr: 'échec' }
        end
        failed = detector.detect(runner: failing_runner)
        raise "Échec de commande pris pour « désactivé »" unless failed[:state] == :unknown && failed[:enabled].nil? && failed[:detected].nil?
        raise "Ligne ports (non vérifiable)" unless renderer.app_firewall_ports_line(failed) == '-- 🛡️ Pare-feu applicatif : non vérifiable'

        garbled_runner = lambda do |_flag|
          { success: true, stdout: "???\n", stderr: '' }
        end
        garbled = detector.detect(runner: garbled_runner)
        raise "Sortie illisible prise pour un état" unless garbled[:state] == :unknown && garbled[:enabled].nil?

        partial_runner = lambda do |flag|
          if flag == '--getstealthmode'
            { success: false, stdout: '', stderr: '' }
          else
            { success: true, stdout: outputs.fetch(flag), stderr: '' }
          end
        end
        partial = detector.detect(runner: partial_runner)
        raise "Mode furtif illisible : état global à conserver" unless partial[:state] == :ok && partial[:stealth].nil? && partial[:evidence].include?('mode furtif : non vérifiable')

        raising_runner = lambda do |_flag|
          raise 'boom'
        end
        raised = detector.detect(runner: raising_runner)
        raise "Exception : état erreur attendu" unless raised[:state] == :error && raised[:enabled].nil?
        raise "Ligne ports (absent)" unless renderer.app_firewall_ports_line(nil).nil?

        real = detector.detect
        real_problems = base.contract_problems(real)
        raise "Lecture réelle : contrat invalide (#{real_problems.join(', ')})" unless real_problems.empty?

        tests_passed += 1
        puts "✅ Lot 5 : pare-feu applicatif macOS (lecture seule) : PASS"
      rescue StandardError => e
        tests_failed += 1
        puts "❌ Lot 5 : pare-feu applicatif : FAIL (#{e.message})"
      end

      family.call('Split Tunnel — regroupement & marquage PROTO1')

      # 14. Lot 6 : Split Tunnel regroupé, marquage PROTO1 nommé, aucun critère modifié
      begin
        renderer = VPNChecker::Renderers::XbarRenderer
        marked_flags = 'UGHS1'
        route_line = lambda do |destination, gateway, flags, iface|
          "#{destination.ljust(18)} #{gateway.ljust(18)} #{flags.ljust(18)} #{iface}"
        end

        lines = []
        (1..9).each { |n| lines << route_line.call("151.101.#{n}.42", '192.168.1.1', marked_flags, 'en1') }
        (1..3).each { |n| lines << route_line.call("104.17.#{n}.11", '192.168.1.1', marked_flags, 'en1') }
        lines << route_line.call('203.0.113.5', '192.168.1.1', 'UGHS', 'en1')
        lines << route_line.call('198.51.100.7', '10.0.0.1', 'UGHS', 'en0')

        menu = renderer.split_menu_lines({ reason: 'Raison.', evidence: lines, state: :unknown })
        raise "Sous-menu Split : 10 lignes attendues, obtenu #{menu.size} : #{menu.inspect}" unless menu.size == 10
        raise "Raison" unless menu[0] == '-- ℹ️ Raison.'
        raise "Rappel PROTO1" unless menu[1].start_with?('-- ℹ️ PROTO1 : marquage posé à la création de la route')
        raise "Groupe marqué" unless menu[2] == '-- 12 route(s) hôte via 192.168.1.1 (en1) • drapeaux UGHS1 • marquage PROTO1'
        raise "Adresses triées, quatre par ligne" unless menu[3] == '-- 104.17.1.11 · 104.17.2.11 · 104.17.3.11 · 151.101.1.42'
        raise "Groupe sans marquage" unless menu[6] == '-- 1 route(s) hôte via 192.168.1.1 (en1) • drapeaux UGHS' && menu[7] == '-- 203.0.113.5'
        raise "Autre passerelle" unless menu[8] == '-- 1 route(s) hôte via 10.0.0.1 (en0) • drapeaux UGHS' && menu[9] == '-- 198.51.100.7'

        # Plafond : jamais de troncature silencieuse.
        many = (1..130).map { |n| route_line.call("203.0.#{n / 200}.#{(n % 200) + 1}", '192.168.1.1', marked_flags, 'en1') }
        capped = renderer.split_menu_lines({ evidence: many })
        raise "Plafond : mention des adresses omises" unless capped.last == '-- … +10 adresse(s)'
        raise "Plafond : 120 adresses affichées" unless capped.count { |line| line.include?(' · ') || line.match?(/\A-- \d+\.\d+\.\d+\.\d+\z/) } == 30

        # Assainissement : aucune injection xbar, lignes non routes conservées.
        injected = renderer.split_menu_lines({ reason: 'x', evidence: ["evil|x 192.168.1.1 UGHS1 en1", 'physical_gateway: 192.168.1.1', "9.9.9.9 192.168.1.1 UGHS1 en1 | bash=/bin/sh"] })
        raise "Injection xbar dans le sous-menu Split" if injected.any? { |line| line.include?('|') }
        raise "Ligne non route perdue" unless injected.include?('-- physical_gateway: 192.168.1.1')

        raise "Délai dépassé : raison seule" unless renderer.split_menu_lines({ timed_out: true, reason: 'Délai', evidence: ['timeout'] }) == ['-- ℹ️ Délai']
        raise "Sans résultat" unless renderer.split_menu_lines(nil) == [] && renderer.split_menu_lines({}) == []

        # Titre : marquage nommé, critères inchangés.
        snapshot_class = Struct.new(:routes)
        bypass_stub = Object.new
        def bypass_stub.declared_addresses
          []
        end
        def bypass_stub.declared?(_addresses, _destination)
          false
        end

        reverse_dns_stub = Object.new
        def reverse_dns_stub.lookup(_destination)
          nil
        end

detector_for = lambda do |route_lines|
  VPNChecker::Detectors::SplitTunnelDetector.new(
    snapshot: snapshot_class.new(route_lines),
    bypass_source: bypass_stub,
    reverse_dns: reverse_dns_stub
  )
end
        all_marked = detector_for.call([route_line.call('151.101.1.42', '192.168.1.1', 'UGHS1', 'en1'), route_line.call('151.101.2.42', '192.168.1.1', 'UGHS1', 'en1'), route_line.call('151.101.3.42', '192.168.1.1', 'UGHS1', 'en1')]).detect(vpn_active: true)

        raise "Titre tout marqué" unless all_marked[:message].include?('3 route(s) hôte marquée(s) PROTO1 via interface physique ; fuite non confirmée') && all_marked[:proto1_count] == 3
        mixed = detector_for.call([route_line.call('151.101.1.42', '192.168.1.1', 'UGHS1', 'en1'), route_line.call('151.101.2.42', '192.168.1.1', 'UGHS1', 'en1'), route_line.call('151.101.3.42', '192.168.1.1', 'UGHS', 'en1')]).detect(vpn_active: true)
        raise "Titre mixte" unless mixed[:message].include?('3 route(s) hôte via interface physique, dont 2 marquée(s) PROTO1 ; fuite non confirmée') && mixed[:proto1_count] == 2
        unmarked = detector_for.call([route_line.call('151.101.1.42', '192.168.1.1', 'UGHS', 'en1'), route_line.call('151.101.2.42', '192.168.1.1', 'UGHS', 'en1')]).detect(vpn_active: true)
        raise "Titre sans marquage" unless unmarked[:message].include?('2 route(s) hôte via interface physique ; fuite non confirmée') && unmarked[:proto1_count] == 0
        [all_marked, mixed, unmarked].each do |res|
          raise "Critères Split modifiés" unless res[:state] == :unknown && res[:leak].nil? && res[:detected] == true && res[:severity] == :medium && res[:confidence] == 45
          contract_problems = VPNChecker::Detectors::BaseDetector.contract_problems(res)
          raise "Contrat invalide : #{contract_problems.join(', ')}" unless contract_problems.empty?
        end

        tests_passed += 1
        puts "✅ Lot 6 : Split Tunnel regroupé, marquage PROTO1 nommé, critères inchangés : PASS"
      rescue StandardError => e
        tests_failed += 1
        puts "❌ Lot 6 : Split Tunnel regroupé : FAIL (#{e.message})"
      end

      family.call('DNS / IPv6 / ports par endpoint')
      # 15. Lot 7 : IPv6 sans recherche inutile, origine des DNS, message mixte, réseau injoignable
      begin
        infra = VPNChecker::Infrastructure
        renderer = VPNChecker::Renderers::XbarRenderer

        # 15a. Pas de recherche d'IPv6 publique quand elle ne servirait à rien.
        recorder_class = Class.new(VPNChecker::Intelligence::IPLookupService) do
          attr_reader :calls

          def initialize(http_client: nil)
            super(http_client: http_client)
            @calls = []
            @lock = Mutex.new
          end

          def fetch_fastest(_apis, type)
            @lock.synchronize { @calls << type }
            nil
          end
        end
        without_v6 = recorder_class.new(http_client: Object.new)
        without_v6.fetch_public_ips(ipv6_lookup: false)
        raise "IPv6 recherchée sans interface IPv6 : #{without_v6.calls.inspect}" unless without_v6.calls == [:v4]
        with_v6 = recorder_class.new(http_client: Object.new)
        with_v6.fetch_public_ips
        raise "Recherche IPv6 attendue par défaut" unless with_v6.calls.sort == %i[v4 v6]

        # 15b. Réseau injoignable : un seul essai ; une erreur transitoire reste retentée.
        attempts = 0
        original_start = Net::HTTP.method(:start)
        Net::HTTP.define_singleton_method(:start) do |*_args, **_opts, &_block|
          attempts += 1
          raise Errno::ENETUNREACH, 'test'
        end
        begin
          unreachable = VPNChecker::Network::HTTPClient.new.make_request('https://example.invalid/ip')
          raise "ENETUNREACH : un seul essai attendu (#{attempts})" unless attempts == 1 && unreachable.nil?
          attempts = 0
          Net::HTTP.define_singleton_method(:start) do |*_args, **_opts, &_block|
            attempts += 1
            raise Errno::ECONNRESET, 'test'
          end
          reset = VPNChecker::Network::HTTPClient.new.make_request('https://example.invalid/ip')
          raise "ECONNRESET : deux essais attendus (#{attempts})" unless attempts == 2 && reset.nil?
        ensure
          Net::HTTP.define_singleton_method(:start, original_start)
        end

        # 15c. `scutil --dns` : origine de chaque serveur (défaut, interface, domaine).
        quad9_name = "(#{renderer.strip_leading_symbols(VPNChecker::DNS_PROVIDERS.fetch('9.9.9.9'))})"
        scutil_fixture = <<~SCUTIL
          DNS configuration

          resolver #1
            nameserver[0] : 127.0.0.1
            nameserver[1] : 10.96.0.1
            flags    : Request A records
            reach    : 0x00000002 (Reachable)
            order    : 200000

          resolver #2
            domain   : local
            options  : mdns
            timeout  : 5
            flags    : Request A records
            order    : 300000

          resolver #3
            domain   : corp.example
            nameserver[0] : 10.1.1.1
            flags    : Supplemental, Request A records
            order    : 100000

          DNS configuration (for scoped queries)

          resolver #1
            nameserver[0] : 9.9.9.9
            nameserver[1] : 127.0.0.1
            if_index : 16 (en1)
            flags    : Scoped, Request A records
            reach    : 0x00000002 (Reachable)
        SCUTIL
        resolver = infra::AdvancedDNSResolver.new(Struct.new(:scutil_dns).new(scutil_fixture))
        raise "Liste plate des serveurs modifiée" unless resolver.dns_servers == ['127.0.0.1', '10.96.0.1', '10.1.1.1', '9.9.9.9']
        no_process = lambda do |_ports|
          {}
        end
        proofs = resolver.prove_dns_paths(['127.0.0.1', 'pas-une-ip'], process_lookup: no_process)
        loopback_proof = proofs.find { |proof| proof[:ip] == '127.0.0.1' }
        raise "Origine absente de la preuve" unless loopback_proof[:origin] == 'défaut système ; limité à en1' && loopback_proof[:status] == :local_resolver_observed && loopback_proof[:port] == 53 && loopback_proof[:default_resolver] == true
        invalid_proof = proofs.find { |proof| proof[:ip] == 'pas-une-ip' }
        raise "Adresse invalide : aucune origine attendue" unless invalid_proof[:status] == :unknown && !invalid_proof.key?(:origin)
        raise "Sans scutil : aucun endpoint, aucune erreur" unless infra::AdvancedDNSResolver.new(Struct.new(:scutil_dns).new(nil)).resolver_endpoints == []

        origin_lines = renderer.detail_menu_lines({ evidence_detail: [{ ip: '9.9.9.9', interface: 'utun10', status: :secure_path_observed, origin: 'limité à en1' }] }, 12, reason: false)
        raise "Origine dans le sous-menu" unless origin_lines == ["-- 9.9.9.9 #{quad9_name} via utun10 : via le tunnel • limité à en1"]

        # 15d. Message « DNS mixte » : dit si les serveurs publics sont dans le tunnel.
        mixed_detail = lambda do |public_status|
          [
            { ip: '127.0.0.1', interface: 'lo0', status: :local_resolver_observed },
            { ip: '9.9.9.9', interface: 'utun10', status: :secure_path_observed },
            { ip: '1.1.1.1', interface: 'en1', status: public_status }
          ]
        end
        all_tunnel = renderer.dns_menu_lines({ evidence_detail: mixed_detail.call(:secure_path_observed) }).last
        raise "Message mixte (tous dans le tunnel)" unless all_tunnel.include?('Configuration DNS mixte') && all_tunnel.include?('2 résolveur(s) public(s), tous joints par le tunnel') && all_tunnel.include?('sans chiffrement DNS')
        partly_tunnel = renderer.dns_menu_lines({ evidence_detail: mixed_detail.call(:non_tunnel_path_observed) }).last
        raise "Message mixte (partiel)" unless partly_tunnel.include?('2 résolveur(s) public(s), dont 1 joint(s) par le tunnel')

        tests_passed += 1
        puts "✅ Lot 7 : IPv6 sans recherche inutile, origine des DNS, réseau injoignable : PASS"
      rescue StandardError => e
        tests_failed += 1
        puts "❌ Lot 7 : IPv6, origine des DNS, réseau injoignable : FAIL (#{e.message})"
      end

      # 16. Lot 8 : DNS par endpoint (ip:port), rôle, processus, alerte mixte, note « DNS Chiffré »
      begin
        infra = VPNChecker::Infrastructure
        renderer = VPNChecker::Renderers::XbarRenderer
        detectors = VPNChecker::Detectors

        # `scutil --dns` réel de la machine de référence (blocs mDNS conservés).
        real_scutil = <<~SCUTIL_REAL
          DNS configuration

          resolver #1
            search domain[0] : utun10.viscosity
            nameserver[0] : 127.0.0.1
            port     : 52180
            flags    : Request A records, Request AAAA records
            reach    : 0x00030002 (Reachable,Local Address,Directly Reachable Address)

          resolver #2
            domain   : local
            options  : mdns
            timeout  : 5
            flags    : Request A records
            reach    : 0x00000000 (Not Reachable)
            order    : 300000

          resolver #3
            domain   : utun10.viscosity
            nameserver[0] : 10.96.0.1
            flags    : Supplemental, Request A records
            reach    : 0x00000002 (Reachable)
            order    : 101600

          resolver #4
            domain   : utun10.viscosity
            nameserver[0] : 127.0.0.1
            port     : 52180
            flags    : Supplemental, Request A records, Request AAAA records
            reach    : 0x00030002 (Reachable,Local Address,Directly Reachable Address)
            order    : 102200

          resolver #5
            domain   : 254.169.in-addr.arpa
            options  : mdns
            timeout  : 5
            flags    : Request A records
            reach    : 0x00000000 (Not Reachable)
            order    : 300200

          resolver #10
            domain   : test
            nameserver[0] : 9.9.9.9
            flags    : Request A records
            reach    : 0x00000002 (Reachable)

          resolver #11
            domain   : dev
            nameserver[0] : 9.9.9.9
            flags    : Request A records
            reach    : 0x00000002 (Reachable)

          DNS configuration (for scoped queries)

          resolver #1
            search domain[0] : home
            nameserver[0] : 127.0.0.1
            if_index : 6 (en1)
            flags    : Scoped, Request A records, Request AAAA records
            reach    : 0x00000000 (Not Reachable)

          resolver #2
            search domain[0] : utun10.viscosity
            nameserver[0] : 10.96.0.1
            if_index : 16 (utun10)
            flags    : Scoped, Request A records
            reach    : 0x00000002 (Reachable)

          resolver #3
            search domain[0] : ethernet
            nameserver[0] : 192.0.2.53
            if_index : 4 (en0)
            flags    : Scoped, Request A records
            reach    : 0x00000002 (Reachable)
        SCUTIL_REAL

        # 16a. Endpoints, ports et rôles.
        resolver = infra::AdvancedDNSResolver.new(Struct.new(:scutil_dns).new(real_scutil))
        endpoints = resolver.resolver_endpoints
        expected_endpoints = [
          { ip: '127.0.0.1', port: 52180, default: true, domains: ['utun10.viscosity'], ifaces: [] },
          { ip: '10.96.0.1', port: 53, default: false, domains: ['utun10.viscosity'], ifaces: ['utun10'] },
          { ip: '9.9.9.9', port: 53, default: false, domains: %w[test dev], ifaces: [] },
          { ip: '127.0.0.1', port: 53, default: false, domains: [], ifaces: ['en1'] },
          { ip: '192.0.2.53', port: 53, default: false, domains: [], ifaces: ['en0'] }
        ]
        raise "Endpoints DNS : #{endpoints.inspect}" unless endpoints == expected_endpoints
        raise "DNS scoped Ethernet/Wi-Fi : en0 et en1 doivent être conservées" unless endpoints.any? { |e| e[:ifaces].include?('en0') } && endpoints.any? { |e| e[:ifaces].include?('en1') }
        raise "Liste plate : 3 adresses attendues" unless resolver.dns_servers == ['127.0.0.1', '10.96.0.1', '9.9.9.9', '192.0.2.53']

        # 16b. Une preuve par endpoint, avec rôle et processus du port local.
        base_results = [
          { ip: '127.0.0.1', interface: 'lo0', proven_secure: false, status: :local_resolver_observed, reason: 'fixture' },
          { ip: '10.96.0.1', interface: 'utun10', proven_secure: true, status: :secure_path_observed, reason: 'fixture' },
          { ip: '9.9.9.9', interface: 'utun10', proven_secure: true, status: :secure_path_observed, reason: 'fixture' }
        ]
        requested_ports = []
        lookup = lambda do |ports|
          requested_ports.concat(ports)
          { 52180 => 'adguard-helper', 53 => 'dnscrypt-proxy' }
        end
        expanded = resolver.expand_with_endpoints(base_results, endpoints, lookup)
        raise "Une preuve par endpoint attendue (4), obtenu #{expanded.size}" unless expanded.size == 4
        raise "Ports locaux demandés : #{requested_ports.inspect}" unless requested_ports.sort == [53, 52180]
        by_endpoint = expanded.map { |item| ["#{item[:ip]}:#{item[:port]}", item] }.to_h
        default_proxy = by_endpoint['127.0.0.1:52180']
        raise "Résolveur par défaut" unless default_proxy[:process] == 'adguard-helper' && default_proxy[:origin] == 'défaut système ; domaine utun10.viscosity' && default_proxy[:default_resolver] == true
        scoped_relay = by_endpoint['127.0.0.1:53']
        raise "Résolveur limité à en1" unless scoped_relay[:process] == 'dnscrypt-proxy' && scoped_relay[:origin] == 'limité à en1' && scoped_relay[:default_resolver] == false
        vpn_dns = by_endpoint['10.96.0.1:53']
        raise "DNS du VPN" unless vpn_dns[:origin] == 'domaine utun10.viscosity ; limité à utun10' && !vpn_dns.key?(:process) && vpn_dns[:default_resolver] == false
        domain_only = by_endpoint['9.9.9.9:53']
        raise "Résolveur limité à des domaines" unless domain_only[:origin] == 'domaines test, dev uniquement' && domain_only[:default_resolver] == false
        failing_lookup = lambda do |_ports|
          raise 'boom'
        end
        raise "Recherche de processus en échec : preuves de base attendues" unless resolver.expand_with_endpoints(base_results, endpoints, failing_lookup) == base_results

        # 16c. Libellés : jamais de nom supposé pour un port inhabituel.
        quad9_name = "(#{renderer.strip_leading_symbols(VPNChecker::DNS_PROVIDERS.fetch('9.9.9.9'))})"
        raise "Libellé port inhabituel" unless renderer.dns_server_label('127.0.0.1', 52180, nil) == '127.0.0.1:52180'
        raise "Libellé port standard" unless renderer.dns_server_label('127.0.0.1', 53, nil) == '127.0.0.1 (DNSCrypt / Proxy Local)'
        raise "Libellé processus" unless renderer.dns_server_label('127.0.0.1', 53, 'dnscrypt-proxy') == '127.0.0.1 (processus dnscrypt-proxy)'
        raise "Libellé table fixe" unless renderer.dns_server_label('9.9.9.9', nil, nil) == "9.9.9.9 #{quad9_name}"
        # v5.8.8 : IP privée inconnue -> filet de sécurité sans deviner le
        # propriétaire (liste Proton non exhaustive) ; IP publique inconnue -> libellé nu.
        raise "Filet IP privée absent" unless renderer.dns_server_label('10.128.0.1', nil, nil) == '10.128.0.1 (relais DNS interne (réseau privé))'
        raise "IP publique inconnue doit rester nue" unless renderer.dns_server_label('203.0.113.7', nil, nil) == '203.0.113.7'
        raise "Filet ne doit pas toucher le loopback" unless renderer.dns_server_label('127.0.0.2', nil, nil) == '127.0.0.2'

        # 16d. Sous-menu : endpoints lisibles, aucune alerte « mixte » (9.9.9.9 = domaines seulement).
        dns_leak_like = { evidence_detail: expanded }
        menu = renderer.dns_menu_lines(dns_leak_like)
        expected_menu = [
          '-- 127.0.0.1:52180 (processus adguard-helper) via lo0 : relais local (amont non vérifié) • défaut système ; domaine utun10.viscosity',
          '-- 127.0.0.1 (processus dnscrypt-proxy) via lo0 : relais local (amont non vérifié) • limité à en1',
          '-- 10.96.0.1 (ProtonVPN) via utun10 : via le tunnel • domaine utun10.viscosity ; limité à utun10',
          "-- 9.9.9.9 #{quad9_name} via utun10 : via le tunnel • domaines test, dev uniquement"
        ]
        raise "Sous-menu DNS : #{menu.inspect}" unless menu == expected_menu
        general_public = [
          { ip: '127.0.0.1', port: 53, default_resolver: true, status: :local_resolver_observed },
          { ip: '1.1.1.1', port: 53, default_resolver: true, status: :secure_path_observed }
        ]
        raise "Alerte mixte attendue pour un résolveur public par défaut" unless renderer.dns_menu_lines({ evidence_detail: general_public }).last.include?('Configuration DNS mixte')
        domain_only_public = [
          { ip: '127.0.0.1', port: 53, default_resolver: true, status: :local_resolver_observed },
          { ip: '1.1.1.1', port: 53, default_resolver: false, status: :secure_path_observed }
        ]
        raise "Pas d'alerte mixte pour un résolveur limité à un domaine" if renderer.dns_menu_lines({ evidence_detail: domain_only_public }).any? { |line| line.include?('mixte') }

        # 16e. Les critères du détecteur DNS ne changent pas avec les endpoints.
        endpoint_resolver = Class.new do
          define_method(:dns_servers) { ['127.0.0.1', '10.96.0.1', '9.9.9.9'] }
          define_method(:prove_dns_paths) { |_list| expanded }
        end
        dns_result = detectors::DNSLeakDetector.new(dns_resolver: endpoint_resolver.new).detect(vpn_active: true)
        raise "Critères DNS modifiés" unless dns_result[:state] == :unknown && dns_result[:leak].nil? && dns_result[:detected].nil? && dns_result[:evidence_detail].size == 4
        contract_problems = detectors::BaseDetector.contract_problems(dns_result)
        raise "Contrat DNS invalide : #{contract_problems.join(', ')}" unless contract_problems.empty?

        # 16f. « DNS Chiffré » : le lien avec le résolveur par défaut n'est jamais supposé.
        encrypted = { methods: ['DNSCrypt'], encrypted: true }
        other_owner = renderer.dns_encrypted_menu_lines(encrypted, dns_leak_like)
        raise "Autre processus : avertissement attendu" unless other_owner == ["-- ⚠️ dnscrypt-proxy est actif, mais le résolveur par défaut (127.0.0.1:52180) est géré par adguard-helper"]
        linked = { evidence_detail: [{ ip: '127.0.0.1', port: 53, default_resolver: true, process: 'dnscrypt-proxy', status: :local_resolver_observed }] }
        raise "Lien établi : aucune note" unless renderer.dns_encrypted_menu_lines(encrypted, linked) == []
        unknown_owner = { evidence_detail: [{ ip: '127.0.0.1', port: 52180, default_resolver: true, status: :local_resolver_observed }] }
        unknown_lines = renderer.dns_encrypted_menu_lines(encrypted, unknown_owner)
        raise "Processus inconnu : note attendue" unless unknown_lines.size == 1 && unknown_lines[0].start_with?("-- ℹ️ dnscrypt-proxy est actif, mais le lien avec le résolveur par défaut (127.0.0.1:52180) n'est pas prouvé")
        raise "Sans DNSCrypt : aucune note" unless renderer.dns_encrypted_menu_lines({ methods: [], encrypted: nil }, dns_leak_like) == []
        raise "Sans rôle connu : aucune note" unless renderer.dns_encrypted_menu_lines(encrypted, { evidence_detail: [{ ip: '127.0.0.1', status: :local_resolver_observed }] }) == []
        raise "Sans données : aucune note" unless renderer.dns_encrypted_menu_lines(nil, nil) == []

        tests_passed += 1
        puts "✅ Lot 8 : DNS par endpoint, rôles, processus, alerte mixte, note DNS Chiffré : PASS"
      rescue StandardError => e
        tests_failed += 1
        puts "❌ Lot 8 : DNS par endpoint : FAIL (#{e.message})"
      end

      # 17. Lot 9 : « aucune écoute TCP » ≠ « netstat illisible » ≠ « processus non identifié »
      begin
        infra = VPNChecker::Infrastructure
        renderer = VPNChecker::Renderers::XbarRenderer
        detectors = VPNChecker::Detectors
        port_resolver = infra::PortProcessResolver

        pid_table = [
          'Active Internet connections (including servers)',
          'Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)      rhiwat shiwat    pid   epid state    options',
          'tcp4       0      0  *.445                  *.*                    LISTEN       131072 131072    142      0 0x0100 0x00000106',
          'tcp4       0      0  127.0.0.1.5037         *.*                    LISTEN       131072 131072   9001      0 0x0100 0x00000106'
        ].join("\n") + "\n"
        old_format = "Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)\ntcp4       0      0  *.445                  *.*                    LISTEN\n"

        # 17a. La table n'est « reconnue » que si une colonne pid (ou process:pid) existe.
        parsed = port_resolver.parse_listeners_with_status(pid_table)
        raise "Table reconnue : écoutes attendues" unless parsed[:recognized] == true && parsed[:listeners] == { 445 => { pid: 142, name: nil }, 5037 => { pid: 9001, name: nil } }
        raise "parse_listeners : comportement historique" unless port_resolver.parse_listeners(pid_table) == parsed[:listeners]
        raise "Format sans colonne pid : non reconnu" unless port_resolver.parse_listeners_with_status(old_format) == { recognized: false, listeners: {} }
        raise "Texte vide : non reconnu" unless port_resolver.parse_listeners_with_status('')[:recognized] == false

        # 17b. Statut par port : nom, non identifié, aucune écoute ; jamais d'affirmation sans table lisible.
        netstat_ok = lambda do
          { success: true, stdout: pid_table, stderr: '' }
        end
        ps_partial = lambda do |_pids|
          { success: true, stdout: "  142 /usr/sbin/smbd\n", stderr: '' }
        end
        status = port_resolver.listener_status([445, 5037, 52180], netstat_runner: netstat_ok, ps_runner: ps_partial)
        raise "Statuts : #{status.inspect}" unless status == { 445 => 'smbd', 5037 => :unidentified, 52180 => :no_listener }
        ps_failed = lambda do |_pids|
          { success: false, stdout: '', stderr: 'échec' }
        end
        raise "ps en échec : non identifié, pas d'invention" unless port_resolver.listener_status([445, 52180], netstat_runner: netstat_ok, ps_runner: ps_failed) == { 445 => :unidentified, 52180 => :no_listener }
        netstat_failed = lambda do
          { success: false, stdout: '', stderr: 'échec' }
        end
        raise "netstat en échec : aucune affirmation" unless port_resolver.listener_status([52180], netstat_runner: netstat_failed, ps_runner: ps_partial) == {}
        netstat_old = lambda do
          { success: true, stdout: old_format, stderr: '' }
        end
        raise "Format non reconnu : jamais « aucune écoute »" unless port_resolver.listener_status([52180], netstat_runner: netstat_old, ps_runner: ps_partial) == {}
        netstat_boom = lambda do
          raise 'boom'
        end
        raise "Exception : aucune affirmation" unless port_resolver.listener_status([52180], netstat_runner: netstat_boom, ps_runner: ps_partial) == {}
        raise "Aucun port demandé : netstat non appelé" unless port_resolver.listener_status([], netstat_runner: netstat_boom) == {}
        ps_boom = lambda do |_pids|
          raise 'ps ne doit pas être appelé sans PID'
        end
        raise "Sans PID : ps non appelé" unless port_resolver.listener_status([52180], netstat_runner: netstat_ok, ps_runner: ps_boom) == { 52180 => :no_listener }

        # 17c. Le résolveur par défaut du système (127.0.0.1:52180) sans aucune écoute TCP.
        scutil_text = <<~SCUTIL_LISTENER
          DNS configuration

          resolver #1
            search domain[0] : utun10.viscosity
            nameserver[0] : 127.0.0.1
            port     : 52180
            flags    : Request A records, Request AAAA records
            reach    : 0x00030002 (Reachable,Local Address,Directly Reachable Address)
        SCUTIL_LISTENER
        resolver = infra::AdvancedDNSResolver.new(Struct.new(:scutil_dns).new(scutil_text))
        base_results = [{ ip: '127.0.0.1', interface: 'lo0', proven_secure: false, status: :local_resolver_observed, reason: 'fixture' }]
        endpoints = resolver.resolver_endpoints
        no_listener_lookup = lambda do |_ports|
          { 52180 => :no_listener }
        end
        expanded = resolver.expand_with_endpoints(base_results, endpoints, no_listener_lookup)
        raise "Aucune écoute TCP : listener attendu" unless expanded.size == 1 && expanded[0][:listener] == :no_listener && !expanded[0].key?(:process) && expanded[0][:port] == 52180
        silent_lookup = lambda do |_ports|
          {}
        end
        silent = resolver.expand_with_endpoints(base_results, endpoints, silent_lookup)
        raise "Recherche muette : ni processus ni listener" unless !silent[0].key?(:process) && !silent[0].key?(:listener)

        # 17d. Libellés et sous-menu.
        raise "Libellé sans écoute" unless renderer.dns_server_label('127.0.0.1', 52180, nil, :no_listener) == '127.0.0.1:52180 (aucune écoute TCP : proxy système possible)'
        raise "Libellé non identifié" unless renderer.dns_server_label('127.0.0.1', 52180, nil, :unidentified) == '127.0.0.1:52180 (écoute TCP, processus non identifié)'
        raise "Le nom du processus prime" unless renderer.dns_server_label('127.0.0.1', 52180, 'x', :no_listener) == '127.0.0.1:52180 (processus x)'
        raise "Libellé historique" unless renderer.dns_server_label('127.0.0.1', 53, nil) == '127.0.0.1 (DNSCrypt / Proxy Local)'
        menu = renderer.dns_menu_lines({ evidence_detail: expanded })
        expected_menu = ['-- 127.0.0.1:52180 (aucune écoute TCP : proxy système possible) via lo0 : relais local (amont non vérifié) • défaut système ; domaine utun10.viscosity']
        raise "Sous-menu : #{menu.inspect}" unless menu == expected_menu

        # 17e. Note « DNS Chiffré » : trois situations distinctes.
        encrypted = { methods: ['DNSCrypt'], encrypted: true }
        no_listener_note = renderer.dns_encrypted_menu_lines(encrypted, { evidence_detail: expanded })
        raise "Note sans écoute TCP" unless no_listener_note.size == 1 && no_listener_note[0].start_with?("-- ℹ️ dnscrypt-proxy est actif, mais le résolveur par défaut (127.0.0.1:52180) n'a aucune écoute TCP") && no_listener_note[0].include?('extension réseau')
        unidentified = { evidence_detail: [{ ip: '127.0.0.1', port: 52180, default_resolver: true, listener: :unidentified, status: :local_resolver_observed }] }
        unidentified_note = renderer.dns_encrypted_menu_lines(encrypted, unidentified)
        raise "Note processus non identifié" unless unidentified_note.size == 1 && unidentified_note[0].include?("n'est pas prouvé : processus non identifié")
        owned = { evidence_detail: [{ ip: '127.0.0.1', port: 52180, default_resolver: true, process: 'autre-processus', status: :local_resolver_observed }] }
        raise "Note autre processus" unless renderer.dns_encrypted_menu_lines(encrypted, owned) == ["-- ⚠️ dnscrypt-proxy est actif, mais le résolveur par défaut (127.0.0.1:52180) est géré par autre-processus"]
        linked = { evidence_detail: [{ ip: '127.0.0.1', port: 53, default_resolver: true, process: 'dnscrypt-proxy', status: :local_resolver_observed }] }
        raise "Lien établi : aucune note" unless renderer.dns_encrypted_menu_lines(encrypted, linked) == []

        # 17f. Les critères du détecteur DNS ne changent pas.
        fake_resolver = Class.new do
          define_method(:dns_servers) { ['127.0.0.1'] }
          define_method(:prove_dns_paths) { |_list| expanded }
        end
        dns_result = detectors::DNSLeakDetector.new(dns_resolver: fake_resolver.new).detect(vpn_active: true)
        raise "Critères DNS modifiés" unless dns_result[:state] == :unknown && dns_result[:leak].nil? && dns_result[:detected].nil?
        contract_problems = detectors::BaseDetector.contract_problems(dns_result)
        raise "Contrat DNS invalide : #{contract_problems.join(', ')}" unless contract_problems.empty?

        tests_passed += 1
        puts "✅ Lot 9 : aucune écoute TCP ≠ netstat illisible ≠ processus non identifié : PASS"
      rescue StandardError => e
        tests_failed += 1
        puts "❌ Lot 9 : écoute TCP des résolveurs locaux : FAIL (#{e.message})"
      end

      family.call('v5.9.8 — preuves DNS, routes nommées, plafond de confiance')

      # 20. Lot 10 : DNS chiffré par niveaux, routes annoncées nommées, interfaces
      # par rôle, plafond de confiance du score (affichage seul).
      begin
        detectors = VPNChecker::Detectors
        infra = VPNChecker::Infrastructure
        renderer = VPNChecker::Renderers::XbarRenderer
        score = VPNChecker::Intelligence::SecurityScore

        # 20a. Un port DoH/DoT/DoQ seul n'est JAMAIS un indice d'usage.
        snap_class = Struct.new(:ps_procs, :netstat_snap, :ps_available)
        net_header = "Active Internet connections\nProto Recv-Q Send-Q  Local Address          Foreign Address        (state)\n"
        port_net = infra::NetstatSnapshot.new(net_header +
          "tcp4       0      0  *.853                  *.*                    LISTEN\n" +
          "tcp4       0      0  *.8443                 *.*                    LISTEN\n")
        port_only = detectors::EncryptedDNSDetector.new(snapshot: snap_class.new([], port_net, true)).detect
        raise "Port seul : état unknown attendu" unless port_only[:state] == :unknown && port_only[:encrypted].nil? && port_only[:detected].nil?
        raise "Port seul : niveau port_only attendu" unless port_only[:level] == :port_only && port_only[:methods].include?('DoT')
        raise "Port seul : message non prouvé, sans 🔐" unless port_only[:message].include?('usage DNS chiffré non prouvé') && !port_only[:message].include?('🔐')
        problems = detectors::BaseDetector.contract_problems(port_only)
        raise "Port seul : contrat invalide (#{problems.join(', ')})" unless problems.empty?
        ctx_port = { ip_ok: true, vpn: { active: true, route_based: true }, dns_encrypted: port_only }
        raise "Port seul ne doit pas compter dans la couverture" unless score.coverage(ctx_port) == [1, 6]

        # 20b. Processus reconnu + port : « présent », port noté comme capacité.
        proc_and_port = detectors::EncryptedDNSDetector.new(snapshot: snap_class.new(['dnscrypt-proxy'], port_net, true)).detect
        raise "Processus : état detected conservé" unless proc_and_port[:state] == :detected && proc_and_port[:encrypted] == true && proc_and_port[:level] == :present
        raise "Le port ne doit pas devenir une méthode" unless proc_and_port[:methods] == ['DNSCrypt']
        raise "Port noté comme capacité" unless proc_and_port[:evidence].any? { |line| line.include?('capacité') }
        raise "Niveau présent : ⚪, pas 🔐" unless proc_and_port[:message].start_with?('⚪') && !proc_and_port[:message].include?('🔐')

        # 20c. Libellé « probable » seulement si TOUS les résolveurs par défaut loopback sont dnscrypt.
        present = { level: :present, methods: ['DNSCrypt'], message: '⚪ DNSCrypt présent ; usage système non prouvé' }
        linked_leak = { evidence_detail: [{ ip: '127.0.0.1', port: 53, default_resolver: true, process: 'dnscrypt-proxy', status: :local_resolver_observed }] }
        other_leak = { evidence_detail: [{ ip: '127.0.0.1', port: 53365, default_resolver: true, process: 'com.sparklabs.ViscosityHelper', status: :local_resolver_observed }] }
        mixed_leak = { evidence_detail: linked_leak[:evidence_detail] + other_leak[:evidence_detail] }
        raise "Probable attendu si lien établi" unless renderer.dns_encrypted_label(present, linked_leak).start_with?('🟡 DNSCrypt probable')
        raise "Autre processus : libellé de base" unless renderer.dns_encrypted_label(present, other_leak) == present[:message]
        raise "Mixte : pas de probable" unless renderer.dns_encrypted_label(present, mixed_leak) == present[:message]
        raise "Sans détail : libellé de base" unless renderer.dns_encrypted_label(present, {}) == present[:message]
        raise "Hors niveau present : libellé de base" unless renderer.dns_encrypted_label(port_only, linked_leak) == port_only[:message]
        raise "Sans données" unless renderer.dns_encrypted_label(nil, nil) == '⚪ Non déterminé'

        # 20d. Routes annoncées nommées ; décompte par destination unique.
        route_line = lambda do |destination, gateway, flags, iface|
          "#{destination.ljust(18)} #{gateway.ljust(18)} #{flags.ljust(18)} #{iface}"
        end
        route_snap_class = Struct.new(:routes)
        announced_bypass = Object.new
        def announced_bypass.declared_addresses
          [IPAddr.new('203.0.113.9'), IPAddr.new('203.0.113.10'), IPAddr.new('203.0.113.11')]
        end
        def announced_bypass.declared?(addresses, destination)
          dest = IPAddr.new(destination.to_s)
          addresses.any? { |addr| addr.include?(dest) }
        rescue IPAddr::InvalidAddressError, ArgumentError
          false
        end
        no_rdns = Object.new
        def no_rdns.lookup(_destination)
          nil
        end
        split_for = lambda do |lines|
          detectors::SplitTunnelDetector.new(snapshot: route_snap_class.new(lines), bypass_source: announced_bypass, reverse_dns: no_rdns)
        end
        base_routes = [
          route_line.call('203.0.113.9', '192.168.1.1', 'UGHS1', 'en1'),
          route_line.call('203.0.113.9', '192.168.1.1', 'UGHS1', 'en0'),
          route_line.call('203.0.113.10', '192.168.1.1', 'UGHS1', 'en1')
        ]
        absent = split_for.call(base_routes).detect(vpn_active: true)
        raise "Split : état ok conservé" unless absent[:state] == :ok && absent[:leak] == false && absent[:detected] == false
        raise "Décompte lignes conservé" unless absent[:declared_count] == 3
        raise "Décompte unique attendu" unless absent[:declared_unique_count] == 2
        raise "Route absente nommée : #{absent[:missing_announced].inspect}" unless absent[:missing_announced] == [{ address: '203.0.113.11', where: :absent }]
        problems = detectors::BaseDetector.contract_problems(absent)
        raise "Split : contrat invalide (#{problems.join(', ')})" unless problems.empty?

        vpnb_three = { state: :detected, active_route_count: 3 }
        reconciled = VPNChecker::Application.reconcile_split_tunnel(absent, vpnb_three)
        raise "3 annoncées / 2 uniques : rétrogradation attendue" unless reconciled[:state] == :unknown && reconciled[:leak].nil? && reconciled[:detected] == true
        raise "Message court attendu" unless reconciled[:message] == '🟡 Split Tunnel à réconcilier (2/3 corrélées ; 1 manquante)'
        raise "Raison : '1 route(s)' et cause nommée" unless reconciled[:reason].include?('1 route(s)') && !reconciled[:reason].include?('Cause non déterminée')
        absent_lines = renderer.split_menu_lines(reconciled)
        raise "Route absente listée" unless absent_lines.any? { |line| line.include?('203.0.113.11') && line.include?('absente de la table') }
        raise "Pas de 'Aucun écart'" if absent_lines.any? { |line| line.include?('Aucun écart') }
        raise "Réconciliation : score inchangé (non vérifié)" unless score.coverage({ ip_ok: true, vpn: { active: true, route_based: true }, split_tunnel: reconciled }) == [1, 6]

        other = split_for.call(base_routes + [route_line.call('203.0.113.11', '10.8.0.1', 'UGSc', 'utun10')]).detect(vpn_active: true)
        raise "Route sur autre interface : nommée" unless other[:missing_announced].size == 1 && other[:missing_announced][0][:where] == :other_route && other[:missing_announced][0][:via] == 'utun10'
        other_lines = renderer.split_menu_lines(VPNChecker::Application.reconcile_split_tunnel(other, vpnb_three))
        raise "Autre interface dans le sous-menu" unless other_lines.any? { |line| line.include?('utun10') && line.include?('pas en route hôte physique') }

        complete = split_for.call(base_routes + [route_line.call('203.0.113.11', '192.168.1.1', 'UGHS1', 'en1')]).detect(vpn_active: true)
        raise "Toutes corrélées : aucune route manquante" unless complete[:missing_announced] == [] && complete[:declared_unique_count] == 3
        kept = VPNChecker::Application.reconcile_split_tunnel(complete, vpnb_three)
        raise "3/3 : verdict conservé" unless kept[:state] == :ok && kept[:leak] == false

        # 20e. fold : adresses sous la ligne du groupe ; défaut inchangé.
        fold_input = { reason: 'R.', state: :unknown, evidence: [route_line.call('203.0.113.5', '192.168.1.1', 'UGHS', 'en1')] }
        flat = renderer.split_menu_lines(fold_input)
        folded = renderer.split_menu_lines(fold_input, 120, true)
        raise "Défaut inchangé" unless flat.include?('-- 203.0.113.5') && !flat.any? { |line| line.start_with?('----') }
        raise "fold : adresses imbriquées" unless folded.include?('---- 203.0.113.5') && folded.include?('-- 1 route(s) hôte via 192.168.1.1 (en1) • drapeaux UGHS')

        # 20f. Interfaces comparées par rôle.
        vpnb_iface = { state: :detected, vpn_interface: 'utun10' }
        two_tunnels = renderer.vpn_interface_note(vpnb_iface, { tunnel_type: 'Viscosity (utun0)', interfaces: ['utun0', 'utun10'] })
        raise "Deux tunnels observés : ℹ️" unless two_tunnels && two_tunnels[0] == :info && two_tunnels[1].include?('utun0') && two_tunnels[1].include?('utun10')
        unseen = renderer.vpn_interface_note(vpnb_iface, { tunnel_type: 'Viscosity (utun0)', interfaces: ['utun0'] })
        raise "Tunnel annoncé non observé : ⚠️" unless unseen && unseen[0] == :warn && unseen[1].include?('Interfaces divergentes')
        raise "Même interface : rien" unless renderer.vpn_interface_note(vpnb_iface, { tunnel_type: 'OpenVPN (utun10)', interfaces: ['utun10'] }).nil?
        raise "Sans données : rien" unless renderer.vpn_interface_note(nil, nil).nil?

        # 20g. Plafond de confiance (affichage seul ; calculate/coverage inchangés).
        cap_ctx = {
          ip_ok: true, vpn: { active: true, route_based: true },
          dns_leak: { leak: nil, state: :unknown }, ipv6: { leak: false, state: :ok },
          ks: { state: :unknown, status: '🟡 Non vérifiable', broken: false },
          split_tunnel: { state: :unknown, detected: true, leak: nil },
          dns_encrypted: { encrypted: true, state: :detected }
        }
        raise "calculate inchangé" unless score.calculate(cap_ctx) == 90 && score.coverage(cap_ctx) == [2, 6]
        raise "2/6 : plafonné" unless score.confidence_capped?([2, 6]) && score.display_score(90, [2, 6]) == 70
        raise "3/6 : non plafonné" if score.confidence_capped?([3, 6]) || score.display_score(90, [3, 6]) != 90
        raise "Sous le plafond : inchangé" unless score.display_score(50, [0, 6]) == 50 && score.display_score(25, nil) == 25 && score.display_score(nil, [2, 6]).nil?
        raise "Libellé plafonné" unless renderer.score_display_label(90, [2, 6]) == '70% (plafonné) • 2/6 vérifiés • confiance faible'
        raise "Libellé 0/6" unless renderer.score_display_label(50, [0, 6]) == '50% • 0/6 vérifiés • confiance faible'
        raise "Libellé 3/6" unless renderer.score_display_label(90, [3, 6]) == '90%'
        raise "Libellé complet" unless renderer.score_display_label(90, [6, 6]) == '90%'
        raise "Libellé sans score / couverture" unless renderer.score_display_label(nil, [2, 6]) == 'N/D' && renderer.score_display_label(25, nil) == '25%'
        raise "Libellé historique conservé" unless renderer.score_label(90, [2, 6]) == '90% • partiel (2/6 contrôles vérifiés)'
        raise "Contrôles non vérifiés nommés" unless score.unverified_check_names(cap_ctx) == ['Fuite DNS', 'Kill Switch', 'Split Tunnel', 'DNS chiffré']
        raise "VPN inactif : pas de liste" unless score.unverified_check_names(cap_ctx.merge(vpn: { active: false })).nil?

        # 20i. Route LAN privée annoncée et présente (hôte, interface physique) : corrélée.
        lan_bypass = Object.new
        def lan_bypass.declared_addresses
          [IPAddr.new('203.0.113.9'), IPAddr.new('192.168.0.1')]
        end
        def lan_bypass.declared?(addresses, destination)
          dest = IPAddr.new(destination.to_s)
          addresses.any? { |addr| addr.include?(dest) }
        rescue IPAddr::InvalidAddressError, ArgumentError
          false
        end
        lan_for = lambda do |lines|
          detectors::SplitTunnelDetector.new(snapshot: route_snap_class.new(lines), bypass_source: lan_bypass, reverse_dns: no_rdns)
        end
        pub = route_line.call('203.0.113.9', '192.168.1.1', 'UGHS1', 'en1')
        lan_ok = lan_for.call([pub, route_line.call('192.168.0.1', '192.168.1.1', 'UGHS1', 'en1')]).detect(vpn_active: true)
        raise "LAN privée présente : état ok" unless lan_ok[:state] == :ok && lan_ok[:missing_announced] == [] && lan_ok[:lan_covered_count] == 1 && lan_ok[:declared_unique_count] == 2
        raise "LAN privée : mentionnée" unless lan_ok[:message].include?('LAN privée')
        lan_kept = VPNChecker::Application.reconcile_split_tunnel(lan_ok, { state: :detected, active_route_count: 2 })
        raise "2/2 : verdict conservé" unless lan_kept[:state] == :ok && lan_kept[:leak] == false
        lan_tunnel = lan_for.call([pub, route_line.call('192.168.0.1', '10.8.0.1', 'UGHS1', 'utun10')]).detect(vpn_active: true)
        raise "LAN via tunnel : toujours signalée" unless lan_tunnel[:missing_announced].size == 1 && lan_tunnel[:missing_announced][0][:where] == :other_route
        lan_net = lan_for.call([pub, route_line.call('192.168.0.1', '192.168.1.1', 'UGSc', 'en1')]).detect(vpn_active: true)
        raise "LAN sans drapeau hôte : toujours signalée" unless lan_net[:missing_announced].size == 1 && lan_net[:missing_announced][0][:where] == :other_route
        lan_absent = lan_for.call([pub]).detect(vpn_active: true)
        raise "LAN absente : signalée absente" unless lan_absent[:missing_announced] == [{ address: '192.168.0.1', where: :absent }]

        # 20h. Libellé VPN Bypass compact : chaînes imposées conservées.
        compact = renderer.vpnb_bypass_label({ state: :detected, mode: 'bypass', active_profile: 'Corporate VPN', vpn_interface: 'utun10', vpn_type: 'OpenVPN',
                                               vpn_connected: 'true', active_route_count: 27, route_count: 27, enforcing: 'true', helper_ready: 'true', app_version: '6.0.12' })
        raise "Libellé compact : #{compact}" unless compact == '🟢 Corporate VPN • utun10 (OpenVPN) • connecté • 27 routes • enforcement actif'

        tests_passed += 1
        puts "✅ Lot 20 : DNS chiffré par niveaux, routes nommées, interfaces par rôle, plafond de confiance : PASS"
      rescue StandardError => e
        tests_failed += 1
        puts "❌ Lot 20 : v5.9.8 : FAIL (#{e.message})"
      end

      family.call('v6.0.1 — sockets VPN, VPN Bypass, Little Snitch et DNS')

      # 21. Lot 11 : ports classés par exposition, commandes et en-tête alignés sur la version.
      begin
        renderer = VPNChecker::Renderers::XbarRenderer

        # 21a. Classification par exposition.
        raise "loopback" unless renderer.port_exposure_class({ bind: :loopback, process: 'adb' }) == :loopback
        raise "interface" unless renderer.port_exposure_class({ bind: :interface, process: 'x' }) == :interface
        raise "système (casse ignorée)" unless renderer.port_exposure_class({ bind: :all, process: 'rapportd' }) == :system &&
                                               renderer.port_exposure_class({ bind: :all, process: 'KDC' }) == :system
        raise "application exposée" unless renderer.port_exposure_class({ bind: :all, process: 'Boom 3D' }) == :app
        raise "processus absent ou non identifié = inconnu" unless renderer.port_operational_classification({ bind: :all }) == :unknown &&
                                                                        renderer.port_operational_classification({ bind: :all, process: :unidentified }) == :unknown
        raise "sans données" unless renderer.port_exposure_class(nil) == :unknown && renderer.port_exposure_class({ port: 1 }) == :unknown
        raise "un service système en loopback reste loopback" unless renderer.port_exposure_class({ bind: :loopback, process: 'rapportd' }) == :loopback

        # 21b. Lignes du menu : exposés d'abord, synthèse ⚠️, marqueurs.
        ports = [
          { port: 5037, bind: :loopback, process: 'adb', command: 'LISTEN' },
          { port: 49160, bind: :all, process: 'Boom 3D', command: 'LISTEN' },
          { port: 88, bind: :all, process: 'kdc', command: 'LISTEN' },
          { port: 49159, bind: :all, process: '1Password 7', command: 'LISTEN' }
        ]
        lines = renderer.port_menu_lines(ports)
        expected_lines = [
          '-- ⚠️ 2 port(s) applicatif(s) écoute(s) wildcard à examiner (joignabilité non testée)',
          '-- ⚠️ Port 49160 • 🌐 toutes interfaces • Boom 3D • à examiner (LISTEN)',
          '-- ℹ️ Port 88 • 🌐 toutes interfaces • kdc • Kerberos • service attendu / portée observée (LISTEN)',
          '-- ⚠️ Port 49159 • 🌐 toutes interfaces • 1Password 7 • à examiner (LISTEN)',
          '-- ℹ️ Port 5037 • 🔒 local uniquement • adb • service attendu / portée observée (LISTEN)'
        ]
        raise "Lignes de ports inattendues : #{lines.inspect}" unless lines == expected_lines
        local_only = renderer.port_menu_lines([ports[0]])
        raise "Sans port applicatif exposé : pas de synthèse" unless local_only == ['-- ℹ️ Port 5037 • 🔒 local uniquement • adb • service attendu / portée observée (LISTEN)']
        system_only = renderer.port_menu_lines([ports[2]])
        raise "Service système seul : pas de synthèse ⚠️" if system_only.any? { |line| line.include?('applicatif') }
        raise "Liste vide" unless renderer.port_menu_lines([]) == [] && renderer.port_menu_lines(nil) == []

        # 21b'. Couverture : masquée de la ligne principale dès 50 %, détaillée en sous-menu.
        raise "3/6 : score seul" unless renderer.score_display_label(90, [3, 6]) == '90%'
        raise "2/6 : plafond conservé" unless renderer.score_display_label(90, [2, 6]) == '70% (plafonné) • 2/6 vérifiés • confiance faible'
        raise "Note 3/6" unless renderer.coverage_note_line([3, 6], ['Fuite DNS', 'Kill Switch', 'DNS chiffré']) ==
                                '-- ℹ️ 3/6 contrôles vérifiés • non vérifiés : Fuite DNS, Kill Switch, DNS chiffré (neutres, jamais comptés comme réussis)'
        raise "Note sans noms" unless renderer.coverage_note_line([3, 6], nil) == '-- ℹ️ 3/6 contrôles vérifiés (neutres, jamais comptés comme réussis)'
        raise "Note : rien si complet ou inconnu" unless renderer.coverage_note_line([6, 6], []).nil? && renderer.coverage_note_line(nil, nil).nil?

        # 21c. Commandes de contrôle alignées sur la version.
        commands = VPNChecker.control_commands('VPN-flag610.4m.rb')
        raise "4 commandes attendues" unless commands.size == 4
        raise "ruby -c" unless commands[0] == 'ruby -c VPN-flag610.4m.rb'
        raise "--run-tests" unless commands[1] == 'ruby VPN-flag610.4m.rb --run-tests'
        raise "--debug" unless commands[2].include?('--debug') && commands[2].include?('exit=$?')
        raise "--show-fingerprint" unless commands[3] == 'ruby VPN-flag610.4m.rb --show-fingerprint'
        raise "Nom attendu" unless VPNChecker.expected_file_name == "VPN-flag#{VPNChecker::APP_VERSION.delete('.')}.4m.rb"

        # 21e. Chemin d'appel xbar : fichier réel sans espace, alias seulement si nécessaire.
        action_path = VPNChecker.action_script_path
        current_real = File.expand_path($PROGRAM_NAME)
        expected_current = File.dirname(current_real).include?(' ') ?
          "#{Dir.home}/.xbar-plugins/#{File.basename(current_real)}" : current_real
        raise "Chemin d'appel actions : règle espace/alias incohérente" unless action_path == expected_current
        no_space_path = VPNChecker.action_script_path('/tmp/VPN-flag625.4m.rb')
        raise "Chemin sans espace : le fichier réel doit être conservé" unless no_space_path == '/tmp/VPN-flag625.4m.rb'
        spaced_path = VPNChecker.action_script_path('/tmp/Application Support/VPN-flag625.4m.rb')
        raise "Chemin avec espace : alias .xbar-plugins attendu" unless spaced_path == "#{Dir.home}/.xbar-plugins/VPN-flag625.4m.rb"

        # 21d. En-tête lu en binaire puis normalisé (fonctionne même si
        # Encoding.default_external = US-ASCII).
        header = File.binread(__FILE__).lines.first(90).join.force_encoding(Encoding::UTF_8).scrub
        digits = header.scan(/VPN-flag(\d+)\.4m\.rb/).flatten
        raise "En-tête : aucun nom de fichier" if digits.empty?
        wanted = VPNChecker::APP_VERSION.delete('.')
        stale = digits.reject { |value| value == wanted }
        raise "En-tête incohérent : #{stale.uniq.join(', ')} au lieu de #{wanted}" unless stale.empty?
        raise "Version xbar de l'en-tête" unless header.include?("<xbar.version>v#{VPNChecker::APP_VERSION}</xbar.version>")

        tests_passed += 1
        puts "✅ Lot 21 : ports par exposition, commandes et en-tête alignés sur la version : PASS"
      rescue StandardError => e
        tests_failed += 1
        puts "❌ Lot 21 : version/ports : FAIL (#{e.message})"
      end

      # Lot 22 — attribution lsof par socket, pas seulement par numéro de port.
      begin
        lsof_fixture = <<~LSOF
          COMMAND   PID USER  FD TYPE DEVICE SIZE/OFF NODE NAME
          rapportd  494 fbaux 9u IPv4 0x1    0t0      TCP  *:49152 (LISTEN)
          ServiceCo 659 root  8u IPv4 0x2    0t0      TCP  127.0.0.1:49152 (LISTEN)
          1Password 510 fbaux 7u IPv6 0x3    0t0      TCP  *:49153 (LISTEN)
        LSOF
        parsed_lsof = Infrastructure::PortProcessResolver.parse_lsof_listeners(lsof_fixture)
        raise "lsof : propriétaires multiples perdus" unless parsed_lsof[49152].size == 2
        raise "lsof : PID rapportd absent" unless parsed_lsof[49152].any? { |owner| owner[:pid] == 494 && owner[:bind] == :all }
        raise "lsof : ServiceCo loopback mal classé" unless parsed_lsof[49152].any? { |owner| owner[:pid] == 659 && owner[:bind] == :loopback }
        raise "lsof : IPv6 wildcard absent" unless parsed_lsof[49153].any? { |owner| owner[:family] == 'IPv6' && owner[:bind] == :all }
        tests_passed += 1
        puts "✅ Lot 22 : attribution lsof par PID, endpoint et famille IP : PASS"
      rescue StandardError => e
        tests_failed += 1
        puts "❌ Lot 22 : attribution lsof : FAIL (#{e.message})"
      end

      # Lot 23 — sockets réseau, extension Little Snitch et classification DNS prudente.
      begin
        fixture = <<~LSOF
          COMMAND   PID USER  FD TYPE DEVICE SIZE/OFF NODE NAME
          networkextension 357 root 8u IPv4 0x1 0t0 123 UDP 192.168.1.18:51905->1.1.1.1:53
          networkextension 357 root 9u IPv4 0x2 0t0 124 UDP 10.96.0.2:57384->9.9.9.10:443
          dnscrypt-proxy 349 root 10u IPv4 0x3 0t0 125 UDP 127.0.0.1:53
          Viscosity 22511 user 11u IPv6 0x4 0t0 126 TCP [::1]:50779 (LISTEN)
        LSOF
        sockets = Infrastructure::PortProcessResolver.parse_lsof_network_sockets(fixture)
        raise "4 sockets attendus, reçu #{sockets.size}" unless sockets.size == 4
        ls_dns = sockets.find { |item| item[:pid] == 357 && item[:remote_port] == 53 }
        raise "Little Snitch non attribué à l'extension" unless ls_dns && ls_dns[:owner_class] == :network_extension
        raise "UDP/53 non classé DNS classique" unless ls_dns[:dns_class] == :dns_classic_socket
        ls_443 = sockets.find { |item| item[:pid] == 357 && item[:remote_port] == 443 }
        raise "UDP/443 doit rester indéterminé" unless ls_443 && ls_443[:dns_class] == :port_443_protocol_unknown
        dnscrypt = sockets.find { |item| item[:pid] == 349 }
        raise "DNSCrypt confondu avec l'extension" unless dnscrypt && dnscrypt[:owner_class] == :process
        viscosity = sockets.find { |item| item[:pid] == 22511 }
        raise "IPv6 loopback Viscosity non conservé" unless viscosity && viscosity[:family] == 'IPv6' && viscosity[:local_port] == 50779
        tests_passed += 1
        puts "✅ Lot 23 : sockets TCP/UDP, Little Snitch et prudence DNS : PASS"
      rescue StandardError => e
        tests_failed += 1
        puts "❌ Lot 23 : intégration VPN / Little Snitch : FAIL (#{e.message})"
      end

      # Lot 24 — collecte sans root, UDP wildcard et résultats dig (DNSSEC ≠ chiffrement).
      begin
        parsed = Infrastructure::PortProcessResolver.parse_lsof_network_sockets(<<~LSOF)
          COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME
          sharingd 548 fbaux 12u IPv6 0x1 0t0 58515 UDP *:58515
          identitys 472 fbaux 12u IPv4 0x2 0t0 0 UDP *:*
          adb 2476 fbaux 4u IPv4 0x3 0t0 5353 UDP *:5353
        LSOF
        raise "UDP wildcard avec port perdu" unless parsed.any? { |item| item[:pid] == 548 && item[:local_port] == 58515 && item[:bind] == :all }
        raise "UDP *:* doit être conservé sans port inventé" unless parsed.any? { |item| item[:pid] == 472 && item[:local_port].nil? && item[:bind] == :all }
        raise "UDP adb absent" unless parsed.any? { |item| item[:pid] == 2476 && item[:local_port] == 5353 }

        raise "lsof permission non distingué" unless Infrastructure::PortProcessResolver.lsof_collection_status({ success: true, stdout: "COMMAND PID\n", stderr: 'Operation not permitted' }) == :permission_limited
        raise "lsof vide non distingué" unless Infrastructure::PortProcessResolver.lsof_collection_status({ success: true, stdout: "COMMAND PID\n", stderr: '' }) == :empty
        raise "lsof échec non distingué" unless Infrastructure::PortProcessResolver.lsof_collection_status({ success: false, stdout: '', stderr: 'failed' }) == :unavailable
        raise "lsof format incomplet non distingué" unless Infrastructure::PortProcessResolver.lsof_collection_status({ success: true, stdout: "ligne inattendue\n", stderr: '' }, parsed_count: 0) == :incomplete

        dig_ad = Infrastructure::PortProcessResolver.parse_dig_result(";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n;; flags: qr rd ra ad; QUERY: 1, ANSWER: 1\n;; Query time: 33 msec\n;; SERVER: 127.0.0.1#49388(127.0.0.1)")
        dig_no_ad = Infrastructure::PortProcessResolver.parse_dig_result(";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 2\n;; flags: qr rd ra; QUERY: 1, ANSWER: 1\n;; Query time: 191 msec\n;; SERVER: 127.0.0.1#53530(127.0.0.1)")
        raise "dig Viscosity AD / temps" unless dig_ad[:noerror] && dig_ad[:dnssec_ad] && dig_ad[:query_time_ms] == 33 && dig_ad[:server].include?('49388')
        raise "dig VPN Bypass sans AD" unless dig_no_ad[:noerror] && !dig_no_ad[:dnssec_ad] && dig_no_ad[:query_time_ms] == 191 && dig_no_ad[:server].include?('53530')
        raise "le chiffrement amont doit rester inconnu" unless dig_ad[:encrypted_upstream].nil? && dig_no_ad[:encrypted_upstream].nil?
        tests_passed += 1
        puts "✅ Lot 24 : UDP wildcard, états lsof non-root et preuves dig/DNSSEC : PASS"
      rescue StandardError => e
        tests_failed += 1
        puts "❌ Lot 24 : DNS / sockets non privilégiés : FAIL (#{e.message})"
      end

      # Lot 25 — résultat dig : timeout Viscosity et réponse DNSCrypt avec RRSIG.
      begin
        dig_timeout = Infrastructure::PortProcessResolver.parse_dig_result(
          ';; connection timed out; no servers could be reached'
        )
        raise "timeout Viscosity confondu avec DNS_ERROR" unless !dig_timeout[:responded] && dig_timeout[:timeout] && dig_timeout[:outcome] == :timeout

        dig_dnscrypt = Infrastructure::PortProcessResolver.parse_dig_result(<<~DIG)
          ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 46286
          ;; flags: qr rd ra ad; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 1
          ;; ANSWER SECTION:
          dnssec.works. 427 IN A 46.23.92.212
          dnssec.works. 427 IN RRSIG A 8 2 3600 20261121140514 20261111132536 63735 dnssec.works. signature
          ;; Query time: 30 msec
          ;; SERVER: 127.0.0.1#53(127.0.0.1)
        DIG
        raise "DNSCrypt : réponse NOERROR" unless dig_dnscrypt[:noerror] && dig_dnscrypt[:outcome] == :noerror
        raise "DNSCrypt : AD / RRSIG" unless dig_dnscrypt[:dnssec_ad] && dig_dnscrypt[:rrsig_present]
        raise "DNSCrypt : délai / serveur" unless dig_dnscrypt[:query_time_ms] == 30 && dig_dnscrypt[:server].include?('#53')
        raise "DNSCrypt : chiffrement amont indûment prouvé" unless dig_dnscrypt[:encrypted_upstream].nil?

        tests_passed += 1
        puts "✅ Lot 25 : timeout DNS, RRSIG et séparation DNSSEC/chiffrement : PASS"
      rescue StandardError => e
        tests_failed += 1
        puts "❌ Lot 25 : DNS timeout / RRSIG : FAIL (#{e.message})"
      end

      # Lot 27 — portée détaillée des sockets : wildcard/loopback par famille.
      begin
        fixture = <<~LSOF
          COMMAND   PID USER  FD TYPE DEVICE SIZE/OFF NODE NAME
          v4wild    101 user 9u IPv4 0x1 0t0 TCP *:51001 (LISTEN)
          v6wild    102 user 9u IPv6 0x2 0t0 TCP *:51002 (LISTEN)
          v4loop    103 user 9u IPv4 0x3 0t0 TCP 127.0.0.1:51003 (LISTEN)
          v6loop    104 user 9u IPv6 0x4 0t0 TCP [::1]:51004 (LISTEN)
        LSOF
        parsed = Infrastructure::PortProcessResolver.parse_lsof_listeners(fixture)
        expected = { 51001 => :wildcard_ipv4, 51002 => :wildcard_ipv6,
                     51003 => :loopback_ipv4, 51004 => :loopback_ipv6 }
        expected.each do |port, detail|
          owner = parsed[port]&.first
          raise "port #{port}: portée #{detail} attendue" unless owner && owner[:bind_detail] == detail
        end
        raise 'wildcard IPv6 doit garder le résumé :all' unless parsed[51002].first[:bind] == :all
        raise 'loopback IPv6 doit garder le résumé :loopback' unless parsed[51004].first[:bind] == :loopback
        tests_passed += 1
        puts "✅ Lot 27 : portée des ports IPv4/IPv6 par propriétaire : PASS"
      rescue StandardError => e
        tests_failed += 1
        puts "❌ Lot 27 : portée détaillée des ports : FAIL (#{e.message})"
      end

      # Lot 26 — matrice des réponses DNS : REFUSED distinct de timeout/erreur.
      begin
        refused = Infrastructure::PortProcessResolver.parse_dig_result(<<~DIG)
          ;; ->>HEADER<<- opcode: QUERY, status: REFUSED, id: 5485
          ;; flags: qr rd ra; QUERY: 1, ANSWER: 0
          ;; Query time: 0 msec
          ;; SERVER: 127.0.0.1#53530(127.0.0.1)
        DIG
        targeted = Infrastructure::PortProcessResolver.parse_dig_result(<<~DIG)
          ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 8216
          ;; flags: qr rd ra; QUERY: 1, ANSWER: 1
          ;; Query time: 193 msec
          ;; SERVER: 127.0.0.1#53530(127.0.0.1)
        DIG
        servfail = Infrastructure::PortProcessResolver.parse_dig_result(
          ';; ->>HEADER<<- opcode: QUERY, status: SERVFAIL, id: 7'
        )
        raise "REFUSED doit avoir son état dédié" unless refused[:outcome] == :refused && refused[:responded] && !refused[:timeout]
        raise "NOERROR ciblé doit rester distinct" unless targeted[:outcome] == :noerror && targeted[:noerror]
        raise "SERVFAIL doit avoir son état dédié" unless servfail[:outcome] == :servfail
        raise "REFUSED ne prouve pas le chiffrement amont" unless refused[:encrypted_upstream].nil?
        tests_passed += 1
        puts "✅ Lot 26 : matrice DNS NOERROR / REFUSED / SERVFAIL distincte du timeout : PASS"
      rescue StandardError => e
        tests_failed += 1
        puts "❌ Lot 26 : matrice DNS sélective : FAIL (#{e.message})"
      end

      # Lot 28 — portée scoped DNS ≠ route IP générique ; propriétaire wildcard explicite.
      begin
        resolver = Infrastructure::AdvancedDNSResolver.new(
          Struct.new(:scutil_dns).new(<<~SCUTIL)
            DNS configuration
            resolver #1
              nameserver[0] : 127.0.0.1
            DNS configuration (for scoped queries)
            resolver #2
              nameserver[0] : 9.9.9.9
              if_index : 4 (en1)
              flags : Scoped
          SCUTIL
        )
        endpoints = resolver.resolver_endpoints
        scoped = endpoints.find { |endpoint| endpoint[:ip] == '9.9.9.9' }
        raise "scoped en1 non détecté" unless scoped && scoped[:ifaces] == ['en1'] && !scoped[:default]
        expanded = resolver.expand_with_endpoints(
          [{ ip: '9.9.9.9', interface: 'utun10', proven_secure: true, status: :secure_path_observed }],
          endpoints,
          ->(_ports) { {} }
        ).find { |item| item[:ip] == '9.9.9.9' }
        raise "route utun ne doit pas prouver le resolver scoped en1" unless expanded[:status] == :unknown && !expanded[:proven_secure]
        dns_fixture = resolver.expand_with_endpoints(
          [{ ip: '127.0.0.1', interface: 'lo0', proven_secure: false, status: :local_resolver_observed }],
          [{ ip: '127.0.0.1', port: 53530, default: true, domains: [], ifaces: [] }],
          ->(_ports) { { 53530 => { process: 'vpnb-helper', pid: '42', socket_status: :observed, upstream_sockets: [{ protocol: 'UDP', remote_host: '10.96.0.1', remote_port: 53 }] } } }
        ).first
        raise "corrélation DNS PID/processus absente" unless dns_fixture[:process] == 'vpnb-helper' && dns_fixture[:pid] == '42'
        raise "socket amont DNS non conservé" unless dns_fixture[:upstream_sockets].first[:remote_host] == '10.96.0.1'
        raise "port wildcard sans propriétaire non signalé" unless Renderers::XbarRenderer.port_menu_lines([
          { port: 49711, bind: :all, command: 'LISTEN' }
        ]) == [
          '-- ⚪ Port 49711 • 🌐 toutes interfaces • propriétaire non identifié • qualification inconnue (LISTEN)'
        ]
        tests_passed += 1
        puts "✅ Lot 28 : DNS scoped / propriétaire de port inconnu : PASS"
      rescue StandardError => e
        tests_failed += 1
        puts "❌ Lot 28 : portée DNS / attribution des ports : FAIL (#{e.message})"
      end

      # Lot 29 — sonde DNS manuelle : statuts, résolution et écoute restent distincts.
      begin
        noerror = Renderers::ManualDNSProbe.parse_probe(";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n;; flags: qr rd ra; QUERY: 1, ANSWER: 1\nwww.iana.org. 60 IN A 192.0.2.10\n;; Query time: 12 msec\n")
        raise "NOERROR non conservé" unless noerror[:status] == 'NOERROR' && noerror[:resolution] == :address_obtained && noerror[:addresses] == ['192.0.2.10']
        refused = Renderers::ManualDNSProbe.parse_probe(";; ->>HEADER<<- opcode: QUERY, status: REFUSED, id: 2\n;; flags: qr rd ra; QUERY: 1, ANSWER: 0\n")
        raise "REFUSED confondu" unless refused[:status] == 'REFUSED' && refused[:resolution] == :no_address
        timeout = Renderers::ManualDNSProbe.parse_probe(';; connection timed out; no servers could be reached')
        raise "TIMEOUT confondu" unless timeout[:status] == 'TIMEOUT'
        tcp_listener = Renderers::ManualDNSProbe.listener_state(53, "tcp4 0 0 127.0.0.1.53 *.* LISTEN\n")
        raise "Écoute TCP non reconnue" unless tcp_listener == :observed
        raise "Score sonde non nul" unless Renderers::ManualDNSProbe.menu_lines({ 'tested_at' => '2026-11-15T00:00:00Z', 'relays' => [], 'score_impact' => 0 }).last.include?('aucun effet sur le score')
        tests_passed += 1
        puts "✅ Lot 29 : sonde DNS opt-in, statuts et score neutre : PASS"
      rescue StandardError => e
        tests_failed += 1
        puts "❌ Lot 29 : sonde DNS opt-in : FAIL (#{e.message})"
      end

      # Lot 30 — résolveur système scutil distinct du port Viscosity configuré.
      begin
        scutil_fixture = <<~SCUTIL
          DNS configuration

          resolver #1
            nameserver[0] : 127.0.0.1
            port     : 50525
            flags    : Request A records
            order    : 200000

          resolver #2
            domain   : example.test
            nameserver[0] : 127.0.0.1
            port     : 53530
            flags    : Supplemental, Request A records

          DNS configuration (for scoped queries)
          resolver #1
            nameserver[0] : 127.0.0.1
            port     : 53531
            if_index : 4 (en1)
            flags    : Scoped, Request A records
        SCUTIL
        endpoints = Renderers::ManualDNSProbe.system_resolver_endpoints(scutil_fixture)
        raise "Port système 50525 non détecté : #{endpoints.inspect}" unless endpoints == [{ ip: '127.0.0.1', port: 50525, default: true, domains: [], ifaces: [] }]
        menu = Renderers::ManualDNSProbe.menu_lines({
          'tested_at' => '2026-11-15T00:00:00Z', 'system_resolvers' => endpoints,
          'viscosity_configured_port' => nil, 'relays' => [], 'score_impact' => 0
        })
        raise "Port système non distingué" unless menu.any? { |line| line.include?('Résolveur système par défaut : 127.0.0.1:50525') }
        raise "Port Viscosity statique obsolète" if menu.any? { |line| line.include?('127.0.0.1:49395') }
        raise "Score sonde modifié" unless menu.last.include?('aucun effet sur le score')
        tests_passed += 1
        puts "✅ Lot 30 : résolveur système dynamique, sans port Viscosity codé en dur : PASS"
      rescue StandardError => e
        tests_failed += 1
        puts "❌ Lot 30 : résolveur système / port Viscosity : FAIL (#{e.message})"
      end

      # Lot 31 — audit DNSCrypt en lecture seule, sans preuve excessive.
      begin
        fixture = <<~TOML
          server_names = ['cloudflare', 'quad9-dnscrypt-ip4-filter-pri']
          lb_strategy = 'p2'

          [anonymized_dns]
          routes = [
            { server_name = 'quad9-dnscrypt-ip4-filter-pri', via = [
              'anon-cs-belgium',
              'anon-cs-dus',
              'anon-cs-austria'
            ] }
          ]

          [blocked_names]
          blocked_names_file = '/tmp/vpn-checker-blocked-names.txt'

          # [sources.dnscry-pt-resolvers]
        TOML
        parsed = Renderers::DNSCryptConfigAudit.parse_config(fixture, '/usr/local/etc/dnscrypt-proxy.toml')
        raise "Fixture TOML invalide : #{parsed[:parse_error]}" unless parsed[:status] == :ok
        raise "Serveurs DNSCrypt" unless parsed[:server_names] == ['cloudflare', 'quad9-dnscrypt-ip4-filter-pri']
        raise "Load balancing" unless parsed[:lb_strategy] == 'p2'
        route = parsed[:anonymized_routes].first
        raise "Route Quad9 absente" unless route && route[:server_name] == 'quad9-dnscrypt-ip4-filter-pri'
        raise "Relais CryptoStorm incomplets" unless route[:via] == %w[anon-cs-belgium anon-cs-dus anon-cs-austria]
        raise "Source DNSCry.pt commentée considérée active" if parsed[:dnscry_pt_source_active]
        raise "Blocage local non détecté" unless parsed[:blocked_names_section_active]
        menu = Renderers::DNSCryptConfigAudit.menu_lines(parsed.merge(checked_at: '2026-11-17T00:00:00+01:00'))
        raise "Audit ne doit pas prétendre prouver le chaînage" unless menu.any? { |line| line.include?('usage macOS, chaînage et chiffrement amont non prouvés') }
        raise "Audit doit rester sans effet sur le score" unless menu.last.include?('aucun effet sur le score')

        tiarap_fixture = "server_names = ['cloudflare', 'tiarap']\n"
        tiarap = Renderers::DNSCryptConfigAudit.parse_config(tiarap_fixture)
        raise "Le parseur doit conserver le serveur déclaré" unless tiarap[:server_names].include?('tiarap')

        tests_passed += 1
        puts "✅ Lot 31 : audit DNSCrypt local, opt-in et sans preuve excessive : PASS"
      rescue StandardError => e
        tests_failed += 1
        puts "❌ Lot 31 : audit DNSCrypt : FAIL (#{e.message})"
      end

      # Lot 32 — parseur TOML strict et audit du fichier de blocage (v6.1.1).
      begin
        toml = Renderers::MiniToml
        audit = Renderers::DNSCryptConfigAudit
        blocklist = Renderers::DNSCryptBlocklist
        parse_error = Renderers::MiniToml::ParseError

        # 32a. Commentaires et apostrophes dans un tableau multiligne :
        # un serveur commenté ne doit jamais être compté comme déclaré.
        commented = <<~TOML
          server_names = [
            'cloudflare',   # don't touch
            # 'quad9-doh',
            "quad9-dnscrypt-ip4-filter-pri", # "commentaire"
            'doh.dns.sb',
            'adguard-dns-doh'
          ]
          lb_strategy = 'p2'
        TOML
        doc = toml.parse(commented)
        expected_servers = ['cloudflare', 'quad9-dnscrypt-ip4-filter-pri', 'doh.dns.sb', 'adguard-dns-doh']
        raise "Serveur commenté compté ou apostrophe mal gérée : #{doc['server_names'].inspect}" unless doc['server_names'] == expected_servers
        raise "lb_strategy" unless doc['lb_strategy'] == 'p2'

        # 32b. Entrées invalides : ParseError explicite, jamais une valeur devinée.
        bad_inputs = {
          'tableau non fermé' => "server_names = ['a', 'b'\n",
          'clé dupliquée' => "lb_strategy = 'p2'\nlb_strategy = 'p3'\n",
          'table dupliquée' => "[blocked_names]\na = 1\n[blocked_names]\nb = 2\n",
          'chaîne non fermée' => "server_names = ['a]\n",
          'chaîne multiligne' => "x = \"\"\"abc\"\"\"\n",
          'échappement invalide' => "x = \"a\\qb\"\n",
          'date non supportée' => "x = 2026-11-17\n",
          'valeur absente' => "x = \n",
          'fin de ligne' => "x = 1 2\n"
        }
        bad_inputs.each do |label, source|
          raised = false
          begin
            toml.parse(source)
          rescue parse_error
            raised = true
          end
          raise "#{label} : ParseError attendue" unless raised
        end
        begin
          toml.parse("lb_strategy = 'p2'\nlb_strategy = 'p3'\n")
        rescue parse_error => e
          raise "Numéro de ligne attendu : #{e.message}" unless e.message.include?('ligne 2')
        end

        # 32c. Configuration représentative + fichier de blocage de 100 000+ lignes.
        Dir.mktmpdir('vpnchecker-lot32') do |dir|
          list_path = File.join(dir, 'blocked-names.txt')
          lines = []
          100_000.times { |i| lines << "host#{i}.example.test" }
          lines.concat(['host1.example.test', 'host2.example.test', 'HOST3.example.test'])
          lines.concat(['=exact.example.test', 'ads*.example.test', 'sched.example.test@night'])
          lines.concat(['# commentaire 1', '#commentaire 2', '   # commentaire 3', '', '   '])
          lines.concat(['0.0.0.0 hosts.example.test', '-bad.example.test', 'bad..example.test',
                        "#{'a' * 64}.example.test", 'a@b@c'])
          File.write(list_path, lines.join("\n") + "\n")

          stats = blocklist.audit(list_path)
          raise "Statut blocage : #{stats[:status]}" unless stats[:status] == :ok
          raise "Lignes totales : #{stats[:total_lines]}" unless stats[:total_lines] == 100_016
          raise "Lignes vides : #{stats[:blank]}" unless stats[:blank] == 2
          raise "Commentaires : #{stats[:comments]}" unless stats[:comments] == 3
          raise "Entrées valides : #{stats[:valid]}" unless stats[:valid] == 100_006
          raise "Entrées uniques : #{stats[:unique_valid]}" unless stats[:unique_valid] == 100_003
          raise "Doublons : #{stats[:duplicates]}" unless stats[:duplicates] == 3
          raise "Invalides : #{stats[:invalid]}" unless stats[:invalid] == 5
          raise "Raisons : #{stats[:invalid_by_reason].inspect}" unless stats[:invalid_by_reason] == { hosts_format: 1, bad_label: 3, syntax: 1 }
          raise "Genres : #{stats[:kinds].inspect}" unless stats[:kinds] == { domain: 100_004, exact: 1, pattern: 1 }
          raise "Échantillons : #{stats[:invalid_samples].inspect}" unless stats[:invalid_samples].first == [100_012, :hosts_format]
          raise "Le contenu des entrées ne doit pas être conservé" if stats[:invalid_samples].flatten.any? { |value| value.is_a?(String) }
          raise "Troncature indue" if stats[:truncated]

          raise "Fichier trop volumineux" unless blocklist.audit(list_path, max_bytes: 10)[:status] == :too_large
          raise "Fichier absent" unless blocklist.audit(File.join(dir, 'absent.txt'))[:status] == :not_found
          raise "Non configuré" unless blocklist.audit(nil)[:status] == :not_configured

          # UTF-8 invalide : compté comme invalide, sans exception ni résultat vide.
          binary_path = File.join(dir, 'binary.txt')
          File.binwrite(binary_path, "ok.example.test\n\xFF\xFEbad\n")
          binary = blocklist.audit(binary_path)
          raise "UTF-8 invalide : statut #{binary[:status]}" unless binary[:status] == :ok
          raise "UTF-8 invalide : comptes" unless binary[:valid] == 1 && binary[:invalid] == 1
          raise "UTF-8 invalide : raison" unless binary[:invalid_by_reason] == { encoding: 1 } && binary[:invalid_samples] == [[2, :encoding]]

          real_like = <<~TOML
            server_names = ['cloudflare', 'quad9-dnscrypt-ip4-filter-pri', 'doh.dns.sb', 'adguard-dns-doh']
            lb_strategy = 'p2'
            listen_addresses = ['127.0.0.1:53']

            [blocked_names]
            blocked_names_file = 'blocked-names.txt'

            [sources.'public-resolvers']
            urls = ['https://example.invalid/resolvers.md']

            # [sources.'dnscry-pt-resolvers']
            # urls = ['https://example.invalid/dnscry.md']

            [anonymized_dns]
            routes = [
              { server_name = 'quad9-dnscrypt-ip4-filter-pri', via = [
                'anon-cs-belgium', # relais 1
                'anon-cs-dus',
                'anon-cs-austria'
              ] }
            ]
          TOML
          config_path = File.join(dir, 'dnscrypt-proxy.toml')
          parsed = audit.parse_config(real_like, config_path)
          raise "Statut configuration : #{parsed[:status]}" unless parsed[:status] == :ok
          raise "Quatre serveurs attendus" unless parsed[:server_names] == %w[cloudflare quad9-dnscrypt-ip4-filter-pri doh.dns.sb adguard-dns-doh]
          raise "Stratégie" unless parsed[:lb_strategy] == 'p2'
          raise "Route Quad9" unless parsed[:anonymized_routes].size == 1 && parsed[:anonymized_routes].first[:via] == %w[anon-cs-belgium anon-cs-dus anon-cs-austria]
          raise "Source DNSCry.pt commentée considérée active" if parsed[:dnscry_pt_source_active]
          raise "Section blocage" unless parsed[:blocked_names_section_active]
          raise "Chemin relatif non résolu" unless parsed[:blocked_names_file] == list_path
          raise "Doublons non remontés" unless parsed[:blocklist][:unique_valid] == 100_003 && parsed[:blocklist][:duplicates] == 3
          raise "Aucun point d'attention attendu : #{parsed[:issues].inspect}" unless parsed[:issues].empty?

          menu = audit.menu_lines(parsed.merge(checked_at: '2026-11-17T00:00:00+01:00'))
          raise "Menu : lignes" unless menu.any? { |line| line.include?('Lignes : 100 016 au total') }
          raise "Menu : uniques" unless menu.any? { |line| line.include?('100 003 uniques') }
          raise "Menu : doublons" unless menu.any? { |line| line.include?('3 doublon(s)') }
          raise "Menu : invalides" unless menu.any? { |line| line.include?('Entrées invalides : 5') }
          raise "Menu : échantillon" unless menu.any? { |line| line.include?('l.100012 (format hosts)') }
          raise "Menu : grammaire approchée" unless menu.any? { |line| line.include?('chargement réel par dnscrypt-proxy non prouvé') }
          raise "Menu : fichier de blocage ne doit pas lister de domaine" if menu.any? { |line| line.include?('host1.example.test') }
          raise "Menu : sans effet sur le score" unless menu.last.include?('aucun effet sur le score')
        end

        # 32d. Échecs de configuration : statut explicite, aucune conclusion.
        broken = audit.parse_config("server_names = ['a'\n")
        raise "Parse error attendu" unless broken[:status] == :parse_error
        broken_menu = audit.menu_lines(broken.merge(checked_at: '2026-11-17T00:00:00+01:00'))
        raise "Menu parse error" unless broken_menu.any? { |line| line.include?('aucune conclusion') }
        raise "Menu parse error : score" unless broken_menu.last.include?('aucun effet sur le score')

        wrong_type = audit.parse_config("server_names = 'cloudflare'\nlb_strategy = 3\n")
        raise "Types invalides non signalés" unless wrong_type[:status] == :ok && wrong_type[:issues].size == 2 && wrong_type[:server_names].empty?

        tests_passed += 1
        puts "✅ Lot 32 : parseur TOML strict, audit du fichier de blocage (100 000+ lignes) : PASS"
      rescue StandardError => e
        tests_failed += 1
        puts "❌ Lot 32 : parseur TOML / fichier de blocage : FAIL (#{e.message})"
      end

      

      # Lot 33 — DNSDiag/bash.ws : garde d'identifiant, sondes bornées et timeout tracé.
      begin
        diag = Renderers::DNSDiag
        fetch_calls = []
        resolver_calls = []
        resolver_lock = Mutex.new
        valid_id = 'fixture621'
        valid_body = '[{"type":"dns","ip":"203.0.113.1","country_name":"ZZ","asn":"AS64500"}]'
        fetcher = lambda do |url|
          fetch_calls << url
          url.end_with?('/id') ? valid_id : valid_body
        end
        resolver = lambda do |hostname|
          resolver_lock.synchronize { resolver_calls << hostname }
          true
        end

        ws_ok = diag.run_bash_ws(fetcher: fetcher, resolver: resolver, deadline_seconds: 1.0)
        expected_probes = (1..diag::PROBE_COUNT).map { |i| "#{i}.#{valid_id}.#{diag::BASH_WS_HOST}" }.sort
        raise "bash.ws nominal : statut" unless ws_ok[:status] == :ok
        raise "bash.ws nominal : nombre de sondes" unless resolver_calls.sort == expected_probes
        raise "bash.ws nominal : séquence HTTP" unless fetch_calls == [
          "https://#{diag::BASH_WS_HOST}/id",
          "https://#{diag::BASH_WS_HOST}/dnsleak/test/#{valid_id}?json"
        ]

        # Un identifiant absent, trop long ou non brut doit arrêter le flux avant
        # toute résolution ; une seule lecture /id, aucune lecture du JSON.
        [nil, '<html>erreur</html>', 'identifiant invalide', 'a' * 65].each do |bad_id|
          calls = []
          probes = []
          failed = diag.run_bash_ws(
            fetcher: lambda { |url| calls << url; bad_id },
            resolver: lambda { |hostname| probes << hostname },
            deadline_seconds: 0.1
          )
          raise "Identifiant invalide accepté : #{bad_id.inspect}" unless failed[:status] == :unavailable && failed[:reason] == 'identifiant bash.ws non obtenu'
          raise "Sondes lancées malgré un identifiant invalide" unless probes.empty?
          raise "Requête résultat lancée malgré un identifiant invalide" unless calls == ["https://#{diag::BASH_WS_HOST}/id"]
        end

        # fetch_https représente nil pour timeout, HTTP non 2xx ou corps > 65 536 octets.
        raise "Plafond HTTP bash.ws modifié" unless diag::MAX_HTTP_BYTES == 65_536
        no_id_probes = []
        oversized = diag.run_bash_ws(
          fetcher: lambda { |_url| nil },
          resolver: lambda { |hostname| no_id_probes << hostname }
        )
        raise "Échec fetch ID : statut" unless oversized[:status] == :unavailable
        raise "Échec fetch ID : sondes interdites" unless no_id_probes.empty?

        # Résultat final inaccessible : les sondes sont faites, mais aucune
        # conclusion positive n'est inventée.
        result_calls = 0
        result_missing = diag.run_bash_ws(
          fetcher: lambda do |_url|
            result_calls += 1
            result_calls == 1 ? valid_id : nil
          end,
          resolver: ->(_hostname) { true }
        )
        raise "Résultat bash.ws absent mal classé" unless result_missing[:status] == :unavailable && result_missing[:reason] == 'résultat bash.ws non obtenu'

        # Timeout de fetch_https : vérifie le traçage via l'API réelle du Logger,
        # sans réseau et sans écrire dans le journal utilisateur.
        original_http_start = Net::HTTP.method(:start)
        original_log_timeout = Logger.method(:log_timeout)
        timeout_events = []
        begin
          Logger.define_singleton_method(:log_timeout) do |context_name, details = ''|
            timeout_events << [context_name, details]
          end
          Net::HTTP.define_singleton_method(:start) do |*_args, **_kwargs, &_block|
            raise Timeout::Error, 'fixture timeout'
          end
          timeout_result = diag.fetch_https("https://#{diag::BASH_WS_HOST}/id")
          raise "Timeout HTTP non neutralisé" unless timeout_result.nil?
          raise "Timeout HTTP non tracé" unless timeout_events.any? { |event| event[0] == 'DNSDiag.fetch_https' && event[1].include?('Timeout::Error') }

          oversized_response = Class.new(Net::HTTPSuccess) do
            def initialize(body); @fixture_body = body; end
            def body; @fixture_body; end
          end.new('x' * (diag::MAX_HTTP_BYTES + 1))
          fake_http = Object.new
          fake_http.define_singleton_method(:request) { |_request| oversized_response }
          Net::HTTP.define_singleton_method(:start) do |*_args, **_kwargs, &block|
            block.call(fake_http)
          end
          large_result = diag.fetch_https("https://#{diag::BASH_WS_HOST}/id")
          raise "Corps HTTP trop volumineux accepté" unless large_result.nil?
        ensure
          Net::HTTP.define_singleton_method(:start, original_http_start)
          Logger.define_singleton_method(:log_timeout, original_log_timeout)
        end

        tests_passed += 1
        puts "✅ Lot 33 : bash.ws résilient, garde d'identifiant, taille HTTP et traçage timeout : PASS"
      rescue StandardError => e
        tests_failed += 1
        puts "❌ Lot 33 : DNSDiag/bash.ws : FAIL (#{e.message})"
      end

      # Lot 34 — correctifs v6.1.3 : verdict de blocage, noms lsof, Query time.
      begin
        probe = Renderers::DNSCryptBlockProbe
        resolver = Infrastructure::PortProcessResolver
        resolved_item = { outcome: :resolved }
        control = { outcome: :resolved }
        raise "Verdict mixte résolue + NXDOMAIN" unless probe.verdict([{ outcome: :nxdomain }, resolved_item, { outcome: :empty }], control) == :blocking_not_observed
        raise "Verdict NXDOMAIN seuls" unless probe.verdict([{ outcome: :nxdomain }, { outcome: :empty }], control) == :inconclusive
        raise "Verdict partiel" unless probe.verdict([{ outcome: :blocked_hinfo }, resolved_item], control) == :partial

        data = { status: 'ok', tested_at: 't', host: '127.0.0.1', port: 53, control: control, eligible: 10,
                 verdict: :blocking_not_observed, results: [{ line: 1, outcome: :nxdomain }, { line: 2, outcome: :resolved }] }
        menu = probe.menu_lines(JSON.parse(JSON.generate(data)))
        raise "Menu : non concluantes" unless menu.any? { |line| line.include?('1 entrée(s) non concluante(s)') }

        raise "Décodage \\x20" unless resolver.decode_lsof_name('Boom\\x203') == 'Boom 3'
        raise "Décodage UTF-8" unless resolver.decode_lsof_name('Caf\\xc3\\xa9') == 'Café'
        raise "Nom simple altéré" unless resolver.decode_lsof_name('rapportd') == 'rapportd'
        lsof = "COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\nBoom\\x203 700 root 8u IPv4 0x1 0t0 TCP *:49157 (LISTEN)\n"
        raise "lsof : commande non décodée" unless resolver.parse_lsof_listeners(lsof)[49157].first[:process] == 'Boom 3'
        sockets = resolver.parse_lsof_network_sockets("COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\nBoom\\x203 700 root 8u IPv4 0x1 0t0 UDP 127.0.0.1:53\n")
        raise "lsof sockets : commande non décodée" unless sockets.first && sockets.first[:process] == 'Boom 3'
        real_udp = resolver.parse_lsof_network_sockets("dnscrypt- 325 root 7u IPv4 0x635f1989cfac8fad 0t0 UDP 127.0.0.1:53\n")
        raise "lsof : UDP réel macOS à 9 colonnes ignoré" unless real_udp.size == 1 && real_udp.first[:local_port] == 53 && real_udp.first[:dns_class] == :dns_classic_socket

        tests_passed += 1
        puts "✅ Lot 34 : verdict de blocage, décodage lsof : PASS"
      rescue StandardError => e
        tests_failed += 1
        puts "❌ Lot 34 : correctifs v6.1.3 : FAIL (#{e.message})"
      end

      # Lot 35 — provenance et redondance déclarées dans la blocklist fusionnée.
      begin
        blocklist = Renderers::DNSCryptBlocklist
        Dir.mktmpdir('vpn-block-provenance') do |dir|
          list_path = File.join(dir, 'blocked-names.txt')
          File.write(list_path, <<~LIST)
            ########## Blocklist from file:domains-blocklist-local-additions.txt ##########
            # Ignored entries due to the allowlist: 2
            local.example.test
            ########## Blocklist from [https://example.test/list.txt] ##########
            # Ignored duplicates: 7
            # Ignored due to overlapping local patterns: 4
            remote.example.test
            remote.example.test
          LIST
          stats = blocklist.audit(list_path)
          provenance = stats[:provenance]
          raise "Nombre de sections source" unless provenance[:source_sections] == 2
          raise "Sources uniques" unless provenance[:sources].size == 2
          raise "Âge du fichier manquant" unless provenance[:age_days].is_a?(Integer) && provenance[:age_days] >= 0
          expected = { ignored_duplicates: 7, overlapping_patterns: 4, allowlist_excluded: 2 }
          raise "Redondance : #{provenance[:source_redundancy].inspect}" unless provenance[:source_redundancy] == expected
          menu = Renderers::DNSCryptConfigAudit.blocklist_lines(stats)
          raise "Menu provenance" unless menu.any? { |line| line.include?('Provenance : 2 section(s) source') }
          raise "Menu doublons ignorés" unless menu.any? { |line| line.include?('7 doublon(s) ignoré(s)') }
          raise "Menu source" unless menu.any? { |line| line.include?('domains-blocklist-local-additions.txt') }
          raise "Pas de fuite de domaine dans le menu" if menu.any? { |line| line.include?('local.example.test') || line.include?('remote.example.test') }
        end
        tests_passed += 1
        puts "✅ Lot 35 : provenance, âge et redondance de la blocklist : PASS"
      rescue StandardError => e
        tests_failed += 1
        puts "❌ Lot 35 : provenance de la blocklist : FAIL (#{e.message})"
      end

      # Lot 36 — distinction config déclarée / arguments runtime / fichier sondé.
      begin
        audit = Renderers::DNSCryptConfigAudit
        runtime = audit.runtime_process_evidence("  321 /usr/local/opt/dnscrypt-proxy/sbin/dnscrypt-proxy -config '/usr/local/etc/dnscrypt-proxy.toml'\n")
        raise "Processus runtime" unless runtime[:process_count] == 1 && runtime[:pids] == [321]
        raise "Argument -config" unless runtime[:explicit_config_paths] == ['/usr/local/etc/dnscrypt-proxy.toml']
        no_arg = audit.runtime_process_evidence("  322 dnscrypt-proxy\n")
        raise "Absence d'argument -config surinterprétée" unless no_arg[:process_count] == 1 && !no_arg[:config_argument_visible]
        probe = Renderers::DNSCryptBlockProbe
        Dir.mktmpdir('vpn-block-path') do |dir|
          list = File.join(dir, 'small-list.txt')
          File.write(list, "example.test\n")
          data = probe.evaluate(list, runner: lambda { |_host, _port, _name| { stdout: "status: NOERROR\nANSWER: 1\nexample.test. 60 IN A 192.0.2.1\n", stderr: '' } })
          raise "Chemin du fichier sondé" unless data[:blocklist_path] == list
          raise "Taille du fichier sondé" unless data[:blocklist_facts][:bytes] == 13
          menu = probe.menu_lines(data)
          raise "Chemin absent du menu de sonde" unless menu.any? { |line| line.include?(list) }
        end
        tests_passed += 1
        puts "✅ Lot 36 : configuration runtime et fichier réellement sondé : PASS"
      rescue StandardError => e
        tests_failed += 1
        puts "❌ Lot 36 : distinction configuration / runtime / sonde : FAIL (#{e.message})"
      end

      # Lot 37 — audit DNS multicouche : parsing pur et absence d'inférence.
      begin
        audit = VPNChecker::Renderers::DNSStackAudit
        observed = audit.process_observations("AdGuard 123 /Applications/AdGuard.app\nViscosity 456\n")
        raise "Processus AdGuard/Viscosity" unless observed[:adguard] && observed[:viscosity] && !observed[:dnscrypt]
        raise "Extension active reconnue" unless audit.extension_observation("* ABCD com.adguard.mac.adguard.network-extension (1.0) [activated enabled]\n") == :activated_enabled
        raise "Extension absente non surinterprétée" unless audit.extension_observation("No extensions\n") == :not_listed
        rendered = audit.menu_lines({
          tested_at: '2026-11-20T12:00:00Z',
          processes: { adguard: true, viscosity: true, dnscrypt: true },
          adguard_system_extension: :not_listed,
          resolvers: [{ ip: '127.0.0.1', port: 49372, default: true, domain: nil, interface: nil }]
        })
        raise "Chaînage non démontré explicite" unless rendered.any? { |line| line.include?('Chaînage DNS : non démontré') }
        raise "Filtrage effectif non inféré" unless rendered.any? { |line| line.include?('Filtrage AdGuard effectif : non démontré') }
        raise "Impact score nul" unless rendered.any? { |line| line.include?('impact score : 0') }
        tests_passed += 1
        puts "✅ Lot 37 : audit DNS multicouche sans inférence : PASS"
      rescue StandardError => e
        tests_failed += 1
        puts "❌ Lot 37 : audit DNS multicouche : FAIL (#{e.message})"
      end

      # Lot 38 — attribution DNS locale non-root et connectivité indépendante de DNS.
      begin
        net_tools = VPNChecker::Infrastructure::NetTools
        online = net_tools.internet?(hosts: [['1.1.1.1', 443]], connector: ->(_host, _port) { true })
        offline = net_tools.internet?(hosts: [['1.1.1.1', 443]], connector: ->(_host, _port) { raise 'blocked' })
        raise "Sonde TCP/443 injectable" unless online && !offline

        endpoint = [{ ip: '127.0.0.1', port: 49372, default: true, domains: [], ifaces: [] }]
        lsof_fixture = <<~LSOF
          COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME
          adguard 341 fbaux 12u IPv4 0x123 0t0 UDP 127.0.0.1:49372
        LSOF
        attributed = VPNChecker::Renderers::DNSStackAudit.resolver_ownership(endpoint, { success: true, stdout: lsof_fixture, stderr: '' })
        owner = attributed[['127.0.0.1', 49372]]
        raise "Propriétaire DNS local non attribué" unless owner[:status] == :observed && owner[:owners].any? { |item| item[:process] == 'adguard' }

        limited = VPNChecker::Renderers::DNSStackAudit.resolver_ownership(endpoint, { success: false, stdout: '', stderr: 'Operation not permitted' })
        raise "Permissions lsof non distinguées" unless limited[['127.0.0.1', 49372]][:status] == :unavailable

        scoped_fixture = <<~SCUTIL
          DNS configuration
          resolver #1
            nameserver[0] : 127.0.0.1
            port : 49372
            flags : Request A records
          DNS configuration (for scoped queries)
          resolver #1
            nameserver[0] : 127.0.0.1
            port : 53530
            domain : example.test
            if_index : 4 (en1)
            flags : Scoped, Request A records
        SCUTIL
        scoped = VPNChecker::Renderers::DNSStackAudit.resolver_observations(scoped_fixture)
        scoped_endpoint = scoped.find { |item| item[:port] == 53530 }
        raise "Portée scoped perdue" unless scoped_endpoint && scoped_endpoint[:domains] == ['example.test'] && scoped_endpoint[:interfaces] == ['en1']
        scoped_menu = VPNChecker::Renderers::DNSStackAudit.menu_lines({ tested_at: 'test', resolvers: scoped, resolver_command_available: true })
        raise "Libellé scoped absent" unless scoped_menu.any? { |line| line.include?('domaines scoped example.test') && line.include?('interfaces scoped en1') }

        tests_passed += 1
        puts "✅ Lot 38 : attribution DNS non-root, portées scoped et connectivité TCP/443 : PASS"
      rescue StandardError => e
        tests_failed += 1
        puts "❌ Lot 38 : attribution DNS / connectivité : FAIL (#{e.message})"
      end

      # Lot 39 — v6.1.9 : endpoints, déduction non-root, REFUSED scoped, if_index, nwi, PATH, dns-diag.
      begin
        net = Infrastructure::NetEndpoint
        raise "IPv4 hôte:port" unless net.split_host_port('127.0.0.1:53') == ['127.0.0.1', 53]
        raise "IPv4 sans port" unless net.split_host_port('127.0.0.1') == ['127.0.0.1', nil]
        raise "[ipv6]:port" unless net.split_host_port('[::1]:5353') == ['::1', 5353]
        raise "[ipv6]" unless net.split_host_port('[fe80::1]') == ['fe80::1', nil]
        raise "IPv6 nu : aucun port implicite" unless net.split_host_port('::1') == ['::1', nil]
        raise "Zone IPv6 retirée" unless net.split_host_port('fe80::1%en0') == ['fe80::1', nil]
        raise "Port invalide" unless net.split_host_port('127.0.0.1:99999') == [nil, nil]
        raise "Entrée vide" unless net.split_host_port('') == [nil, nil]

        plain = ['dig', '@127.0.0.1', '-p', '53', 'www.iana.org', 'A', '+time=2', '+tries=1', '+noall', '+comments', '+answer', '+stats']
        raise "Commande dig sans -b modifiée" unless net.dig_command('127.0.0.1', 53, 'www.iana.org') == plain
        raise "-b interdit vers 127.0.0.1" if net.dig_command('127.0.0.1', 53, 'www.iana.org', bind_ip: '192.168.1.20').include?('-b')
        raise "-b interdit vers ::1" if net.dig_command('::1', 53, 'www.iana.org', bind_ip: '192.168.1.20').include?('-b')
        raise "-b attendu vers une cible distante" unless net.dig_command('9.9.9.9', 53, 'www.iana.org', bind_ip: '192.168.1.20').each_cons(2).include?(['-b', '192.168.1.20'])
        raise "-b famille incompatible" if net.dig_command('2620:fe::fe', 53, 'www.iana.org', bind_ip: '192.168.1.20').include?('-b')

        executor = Infrastructure::CommandExecutor
        raise "Outil système non résolu en absolu" unless executor.resolve_command(['dig', '@127.0.0.1'], exists: ->(_path) { true }).first == '/usr/bin/dig'
        raise "Sans binaire système : nom conservé" unless executor.resolve_command(['dig'], exists: ->(_path) { false }).first == 'dig'
        raise "Outil tiers réécrit" unless executor.resolve_command(['vpnb', 'status'], exists: ->(_path) { true }).first == 'vpnb'
        child_path = executor.child_env('/opt/homebrew/bin:/usr/bin')['PATH']
        raise "PATH enfant : système d'abord" unless child_path.start_with?('/usr/bin:/bin:/usr/sbin:/sbin')
        raise "PATH enfant : Homebrew conservé, sans doublon" unless child_path.split(':').include?('/opt/homebrew/bin') && child_path.split(':').count('/usr/bin') == 1

        ifconfig_v = <<~IFCONFIG
          en1: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
            options=400<CHANNEL_IO>
            index 6 eflags=1002080<TXSTART,NOACKPRI,ECN_ENABLE>
          utun10: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1500
            index: 16 eflags=5002080<TXSTART,NOACKPRI>
        IFCONFIG
        index_map = Infrastructure::InterfaceIndex.parse(ifconfig_v)
        raise "ifconfig -v : index -> nom" unless index_map == { 6 => 'en1', 16 => 'utun10' }

        scutil_noname = <<~SCUTIL
          DNS configuration

          resolver #1
            nameserver[0] : 127.0.0.1
            port     : 49166
            flags    : Request A records

          DNS configuration (for scoped queries)

          resolver #1
            nameserver[0] : 10.0.0.1
            if_index : 16
            flags    : Scoped, Request A records
        SCUTIL
        runner_calls = 0
        resolver39 = Infrastructure::AdvancedDNSResolver.new(
          Struct.new(:scutil_dns).new(scutil_noname),
          if_index_runner: -> { runner_calls += 1; ifconfig_v }
        )
        scoped39 = resolver39.resolver_endpoints.find { |item| item[:ip] == '10.0.0.1' }
        raise "if_index sans nom non résolu" unless scoped39 && scoped39[:ifaces] == ['utun10'] && runner_calls == 1
        raise "Résolveur principal nameserver[0]" unless resolver39.primary_resolver_endpoint == { ip: '127.0.0.1', port: 49166, iface: nil }

        named_calls = 0
        Infrastructure::AdvancedDNSResolver.new(
          Struct.new(:scutil_dns).new("DNS configuration (for scoped queries)\nresolver #1\n  nameserver[0] : 9.9.9.9\n  if_index : 4 (en1)\n  flags : Scoped\n"),
          if_index_runner: -> { named_calls += 1; '' }
        ).resolver_endpoints
        raise "ifconfig -v appelé alors que scutil nomme l'interface" unless named_calls.zero?

        nwi_fixture = <<~NWI
          Network information

          IPv4 network interface information
             en1 : flags      : 0x5 (IPv4,DNS)
                   address    : 192.168.1.20
                   reach      : 0x00000002 (Reachable)
             utun10 : flags      : 0x5 (IPv4,DNS)
                   address    : 10.8.0.2
                   reach      : 0x00000003 (Reachable,Transient Connection)

             REACH : flags 0x00000002 (Reachable)

          IPv6 network interface information
             No IPv6 states found

             REACH : flags 0x00000000 (Not Reachable)

          Network interfaces: en1 utun10
        NWI
        nwi = Infrastructure::NetworkInfo.parse_nwi(nwi_fixture)
        raise "nwi IPv4" unless nwi[:ipv4].map { |item| item[:name] } == %w[en1 utun10]
        raise "nwi reach" unless nwi[:ipv4].last[:reach] == ['Reachable', 'Transient Connection']
        raise "nwi IPv6 vide" unless nwi[:ipv6].empty? && nwi[:ipv6_none]
        raise "nwi interfaces" unless nwi[:interfaces] == %w[en1 utun10]

        probe39 = Renderers::ManualDNSProbe
        scoped_endpoints = [{ ip: '127.0.0.1', port: 53530, default: false, domains: ['cic.fr', 'service-public.fr'], ifaces: [] }]
        split_relay = { host: '127.0.0.1', port: 53530, split: true }
        raise "REFUSED hors domaines scoped : attendu" unless probe39.refused_expected?(:refused, split_relay, scoped_endpoints, 'www.iana.org')
        raise "REFUSED dans un domaine scoped : anomalie" if probe39.refused_expected?(:refused, split_relay, scoped_endpoints, 'www.cic.fr')
        default_endpoints = [{ ip: '127.0.0.1', port: 53, default: true, domains: [], ifaces: [] }]
        raise "REFUSED sur résolveur par défaut : jamais attendu" if probe39.refused_expected?(:refused, { host: '127.0.0.1', port: 53 }, default_endpoints, 'www.iana.org')
        raise "NOERROR : sans objet" if probe39.refused_expected?(:noerror, split_relay, scoped_endpoints, 'www.iana.org')
        refused_menu = probe39.menu_lines({
          'tested_at' => '2026-11-21T00:00:00Z', 'system_resolvers' => [], 'score_impact' => 0,
          'relays' => [{ 'name' => 'VPN Bypass', 'host' => '127.0.0.1', 'port' => 53530, 'status' => 'REFUSED',
                         'refused_expected' => true, 'applicable' => true, 'process' => 'absent', 'listener' => 'observed',
                         'resolution' => 'no_address', 'addresses' => [], 'query_time_ms' => 3 }]
        })
        raise "REFUSED attendu non étiqueté" unless refused_menu.any? { |line| line.include?('REFUSED attendu') }

        audit39 = Renderers::DNSStackAudit
        scutil53 = "DNS configuration\nresolver #1\n  nameserver[0] : 127.0.0.1\n  flags : Request A records\n"
        limited_lsof = { success: true, stdout: '', stderr: 'lsof: WARNING: Operation not permitted' }
        deduced = audit39.resolver_observations(scutil53, lsof_result: limited_lsof,
                                                listen_addresses: ['127.0.0.1:53'], dnscrypt_observed: true).first
        raise "Statut socket modifié par la déduction" unless deduced[:owner_status] == :permission_limited && deduced[:owners].empty?
        raise "Déduction config absente" unless deduced[:config_match] == true && deduced[:inferred_owner] == 'dnscrypt-proxy'
        no_process = audit39.resolver_observations(scutil53, lsof_result: limited_lsof,
                                                   listen_addresses: ['127.0.0.1:53'], dnscrypt_observed: false).first
        raise "Sans processus observé : aucune attribution" unless no_process[:config_match] == true && no_process[:inferred_owner].nil?
        other_port = audit39.resolver_observations(scutil53, lsof_result: limited_lsof,
                                                   listen_addresses: ['127.0.0.1:5353'], dnscrypt_observed: true).first
        raise "Port différent : aucune déduction" unless other_port[:config_match].nil?
        deduced_menu = audit39.menu_lines({ tested_at: 'test', resolvers: [deduced], resolver_command_available: true })
        raise "Déduction non étiquetée" unless deduced_menu.any? { |line| line.include?('attribution déduite') && line.include?('dnscrypt-proxy') }
        raise "Limite permissions perdue" unless deduced_menu.any? { |line| line.include?('limité par les permissions') }

        services = audit39.local_service_observations("101 /opt/homebrew/opt/dnscrypt-proxy/sbin/dnscrypt-proxy -config x\n202 /opt/homebrew/bin/tor\n303 /Applications/Tor Browser.app/Contents/MacOS/firefox\n")
        raise "dnscrypt-proxy / tor observés" unless services['dnscrypt-proxy'] == true && services['tor'] == true
        raise "Services absents" unless services['cloudflared'] == false && services['spoofdpi'] == false && services['torsocks'] == false

        context_menu = audit39.menu_lines({
          tested_at: 'test', resolvers: [], resolver_command_available: true, network_context: nwi,
          primary_resolver: { ip: '127.0.0.1', port: 49166, iface: nil }, local_services: services,
          runtime_environment: audit39.runtime_environment(ruby_path: '/opt/homebrew/opt/ruby/bin/ruby', path: '/opt/homebrew/bin:/usr/bin')
        })
        raise "nwi indicatif absent" unless context_menu.any? { |line| line.include?('scutil --nwi') } && context_menu.any? { |line| line.include?('Ne prouve ni le chemin réel') }
        raise "Résolveur principal absent" unless context_menu.any? { |line| line.include?('nameserver[0]') && line.include?('127.0.0.1:49166') }
        raise "Ruby Homebrew non signalé" unless context_menu.any? { |line| line.include?('Ruby Homebrew') }

        diag = Renderers::DNSDiag
        parsed_ws = diag.parse_bash_ws_results('[{"ip":"1.2.3.4","country_name":"NL","asn":"AS1","type":"dns"},{"ip":"DNS may be leaking.","country_name":"","asn":"","type":"conclusion"}]')
        raise "bash.ws : serveurs" unless parsed_ws[:status] == :ok && parsed_ws[:dns_servers].length == 1 && parsed_ws[:dns_servers].first[:ip] == '1.2.3.4'
        raise "bash.ws : conclusion" unless parsed_ws[:conclusion] == 'DNS may be leaking.'
        raise "bash.ws illisible" unless diag.parse_bash_ws_results('<html>')[:status] == :unreadable
        Dir.mktmpdir('vpn_diag') do |dir|
          log = File.join(dir, 'dnscrypt.log')
          File.write(log, (1..40).map { |n| "line #{n}" }.join("\n") + "\n")
          tail = diag.tail_log(log, lines: 3)
          raise "Extrait de log" unless tail[:status] == :ok && tail[:lines] == ['line 38', 'line 39', 'line 40']
          raise "Log absent" unless diag.tail_log(File.join(dir, 'absent.log'))[:status] == :not_found
        end
        raise "Log non configuré" unless diag.tail_log(nil)[:status] == :not_configured
        diag_menu = diag.menu_lines({ tested_at: 'test', bash_ws: { status: :unavailable, reason: 'test' },
                                      dnscrypt_log: { status: :not_configured }, score_impact: 0 })
        raise "dns-diag : non vérifié ≠ sûr" unless diag_menu.any? { |line| line.include?('non vérifié') }
        raise "dns-diag : score neutre" unless diag_menu.last.include?('aucun effet sur le verdict ni le score')

        tests_passed += 1
        puts "✅ Lot 39 : endpoints dynamiques, déduction config, REFUSED scoped, if_index, nwi, PATH, dns-diag : PASS"
      rescue StandardError => e
        tests_failed += 1
        puts "❌ Lot 39 : propositions v6.1.9 : FAIL (#{e.message})"
      end

      # Lot 40 — PF : une référence d'ancre seule n'est pas une règle de blocage.
      begin
        firewall = Infrastructure::FirewallChecker
        enabled = { success: true, stdout: "Status: Enabled\n", stderr: '' }
        anchor_only = { success: true, stdout: "anchor \"zapret\" all\nanchor \"com.apple/*\" all\n", stderr: '' }
        result = firewall.evaluate(enabled, -> { anchor_only }, -> { "en1 utun0 utun10\n" })
        raise "Une référence anchor a été prise pour un blocage" unless result[:firewall_status] == false && result[:state] == :warning && result[:detected] == false
        raise "Le contenu des ancres est surinterprété" unless result[:reason].include?('contenu') && result[:reason].include?('non vérifiée')
        actual_block = { success: true, stdout: "block drop out quick ! utun10 all\n", stderr: '' }
        blocked = firewall.evaluate(enabled, -> { actual_block }, -> { "en1 utun10\n" })
        raise "Règle explicite hors tunnel non détectée" unless blocked[:detected] == true && blocked[:state] == :unknown
        tests_passed += 1
        puts "✅ Lot 40 : PF activé, références d'ancres et règle explicite : PASS"
      rescue StandardError => e
        tests_failed += 1
        puts "❌ Lot 40 : PF/ancres : FAIL (#{e.message})"
      end

      # Lot 41 — séparation présence / test / pair amont / corrélation transactionnelle.
      begin
        audit = VPNChecker::Renderers::DNSStackAudit
        ok = audit.probe_result({ success: true, stdout: ';; ->>HEADER<<- opcode: QUERY, status: SERVFAIL, id: 12\n', stderr: '' })
        raise "SERVFAIL doit compter comme réponse reçue" unless ok[:responded] && ok[:rcode] == 'SERVFAIL'
        failed = audit.probe_result({ success: false, stdout: '', stderr: 'timeout' })
        raise "timeout ne doit pas compter comme réponse" if failed[:responded]
        endpoint = [{ ip: '127.0.0.1', port: 53530, owners: [{ pid: 320, process: 'vpnb-helper' }] }]
        lsof = { success: true, stdout: "COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\nvpnb-helper 320 root 12u IPv4 0x1 0t0 UDP 127.0.0.1:53530->10.96.0.1:53\n" }
        peers = audit.upstream_socket_peers(endpoint, lsof)
        raise "Pair amont socket non attribué" unless peers.length == 1 && peers.first[:upstream_ip] == '10.96.0.1'
        no_peer = audit.upstream_socket_peers(endpoint, { success: true, stdout: '' })
        raise "Amont inventé en absence de pair" unless no_peer.empty?
        tests_passed += 1
        puts "✅ Lot 41 : niveaux de preuve DNS séparés : PASS"
      rescue StandardError => e
        tests_failed += 1
        puts "❌ Lot 41 : niveaux de preuve DNS : FAIL (#{e.message})"
      end

      # Lot 42 — événements d'anonymisation DNSCrypt : journal ≠ preuve transactionnelle.
      begin
        diag = Renderers::DNSDiag
        config_audit = Renderers::DNSCryptConfigAudit
        actual_shape = <<~TOML
          server_names = ['quad9-dnscrypt-ip4-nofilter-pri', 'dns.digitale-gesellschaft.ch']
          lb_strategy = 'p2'
          [anonymized_dns]
          routes = [
            { server_name='*', via=['anon-cs-fr', 'anon-cs-nl'] }
          ]
        TOML
        parsed_config = config_audit.parse_config(actual_shape, '/tmp/dnscrypt-proxy.toml', audit_blocklist: false)
        raise "Configuration réelle : statut" unless parsed_config[:status] == :ok
        raise "Configuration réelle : route wildcard" unless parsed_config[:anonymized_routes] == [
          { server_name: '*', via: %w[anon-cs-fr anon-cs-nl] }
        ]
        config_menu = config_audit.menu_lines(parsed_config.merge(checked_at: 'test'))
        raise "Configuration réelle : route non affichée" unless config_menu.any? { |line| line.include?('Route * via : anon-cs-fr, anon-cs-nl') }

        evidence = diag.parse_anonymization_log([
          '[NOTICE] Anonymized DNS: routing everything via [anon-cs-fr anon-cs-nl]',
          '[NOTICE] Anonymizing queries for [quad9-dnscrypt-ip4-nofilter-pri] via [anon-cs-fr]',
          '[NOTICE] [dns.digitale-gesellschaft.ch] OK (DoH) - rtt: 90ms'
        ])
        raise "Relais globaux non extraits" unless evidence[:routing_relays] == %w[anon-cs-fr anon-cs-nl]
        raise "Association serveur/relais non extraite" unless evidence[:server_routes] == [
          { server: 'quad9-dnscrypt-ip4-nofilter-pri', relay: 'anon-cs-fr' }
        ]
        menu = diag.menu_lines({
          tested_at: 'test',
          bash_ws: { status: :unavailable, reason: 'fixture', dns_servers: [] },
          dnscrypt_log: { status: :ok, path: '/tmp/dnscrypt.log', lines: [] },
          anonymization_log: evidence,
          score_impact: 0
        })
        raise "Route globale absente du menu" unless menu.any? { |line| line.include?('anon-cs-fr, anon-cs-nl') }
        raise "Route par serveur absente du menu" unless menu.any? { |line| line.include?('quad9-dnscrypt-ip4-nofilter-pri -> relais anon-cs-fr') }
        raise "Limite transactionnelle absente" unless menu.any? { |line| line.include?('ne prouve pas le chemin de chaque requête utilisateur') }
        empty = diag.parse_anonymization_log(['[NOTICE] [resolver] OK (DoH)'])
        raise "Un simple OK DoH ne doit pas prouver un relais" unless empty[:routing_relays].empty? && empty[:server_routes].empty?
        tests_passed += 1
        puts "✅ Lot 42 : journal d’anonymisation DNSCrypt, niveaux de preuve séparés : PASS"
      rescue StandardError => e
        tests_failed += 1
        puts "❌ Lot 42 : journal d’anonymisation DNSCrypt : FAIL (#{e.message})"
      end

      # 43. Contrat CLI amont VPN Bypass : routes.active JSON + schema v1/v2.
      begin
        vpnb_src = VPNChecker::Infrastructure::VPNBypassSource
        routes_json = '{"ok":true,"result":{"activeRoutes":[{"destination":"93.184.216.34","gateway":"192.168.1.1","source":"example.com"},{"destination":"203.0.113.0/24","gateway":"192.168.1.1","source":"Example Service"},{"destination":"not-an-ip","gateway":"192.168.1.1","source":"bad"}]},"v":1}'
        parsed_routes = vpnb_src.extract_active_route_addresses(routes_json)
        raise "JSON routes.active : destinations manquantes #{parsed_routes.map(&:to_string).inspect}" unless parsed_routes.map(&:to_string).sort == ['203.0.113.0', '93.184.216.34']
        raise "La gateway ne doit pas devenir une destination" if parsed_routes.any? { |ip| ip.to_string == '192.168.1.1' }
        raise "routes.active ok:false doit rester vide" unless vpnb_src.extract_active_route_addresses('{"ok":false,"error":{"code":"app_unreachable"}}').empty?
        legacy_routes = vpnb_src.extract_active_route_addresses("93.184.216.34 -> 192.168.1.1 (example.com)\\n")
        raise "Repli texte routes.active régressé" unless legacy_routes.any? { |ip| ip.to_string == '93.184.216.34' }

        schema1 = '{"ok":true,"result":{"defaultRouteId":"r1","mode":"bypass","routes":[{"id":"r1","name":"Direct","egress":"direct","enabled":true}],"runtime":{"appVersion":"5.2.0","enforcedRouteCount":3,"enforcing":true,"helperReady":true,"vpnConnected":true,"vpnInterface":"utun4","vpnType":"WireGuard"},"schemaVersion":1,"supportedVersion":1},"v":1}'
        meta1 = vpnb_src.parse_status(schema1)
        raise "schemaVersion 1 documenté doit être pris en charge" unless meta1[:state] == :detected && meta1[:schema_version] == 1 && meta1[:vpn_interface] == 'utun4'
        schema2 = vpnb_src.parse_status('{"ok":true,"result":{"defaultRouteId":"r1","mode":"bypass","routes":[{"id":"r1","name":"Direct"}],"runtime":{"appVersion":"6.3.2","enforcedRouteCount":21,"enforcing":true,"helperReady":true,"vpnConnected":true,"vpnInterface":"utun10","vpnType":"OpenVPN"},"schemaVersion":2},"v":1}')
        raise "schemaVersion 2 régressé" unless schema2[:state] == :detected && schema2[:route_count] == 21
        future = vpnb_src.parse_status(schema1.sub('"schemaVersion":1', '"schemaVersion":99'))
        raise "Schéma futur doit rester UNKNOWN" unless future[:state] == :unknown && future[:format_unverified]
        tests_passed += 1
        puts "✅ Lot 43 : CLI VPN Bypass JSON, routes.active et schémas 1/2 : PASS"
      rescue StandardError => e
        tests_failed += 1
        puts "❌ Lot 43 : CLI VPN Bypass JSON, routes.active et schémas 1/2 : FAIL (#{e.message})"
      end

      # 44. Veille amont 2026-11-28 : champs additifs ignorés, schémas non élargis,
      #     aucune déduction depuis des champs non fixturés (why, engine, flowEngine).
      begin
        vpnb44 = VPNChecker::Infrastructure::VPNBypassSource
        base44 = '{"ok":true,"result":{"defaultRouteId":"r1","mode":"bypass","routes":[{"id":"r1","name":"Direct","egress":"direct","enabled":true}],"runtime":{"appVersion":"6.3.2","enforcedRouteCount":21,"enforcing":true,"helperReady":true,"vpnConnected":true,"vpnInterface":"utun10","vpnType":"OpenVPN"},"schemaVersion":2},"v":1}'
        ref44 = vpnb44.parse_status(base44)
        raise "Référence schéma 2 : état détecté attendu" unless ref44[:state] == :detected && ref44[:route_count] == 21

        # Champs additifs documentés (convertedEntries) ou non fixturés (flowEngine, why) : ignorés.
        additive44 = base44.sub('"vpnType":"OpenVPN"}', '"vpnType":"OpenVPN","convertedEntries":4,"flowEngine":{"enabled":false,"state":"off"}},"why":{"matched":true,"verdict":"bypass"}')
        raise "Fixture additive invalide" unless JSON.parse(additive44)['result']['runtime']['convertedEntries'] == 4
        add_meta44 = vpnb44.parse_status(additive44)
        raise "Champs additifs : état détecté attendu" unless add_meta44[:state] == :detected && add_meta44[:schema_version] == 2
        raise "Champs additifs : route_count inchangé attendu" unless add_meta44[:route_count] == 21 && add_meta44[:vpn_interface] == 'utun10'
        raise "engine_state : forme observée flowEngine off attendue" unless add_meta44[:engine_state] == 'flowEngine off, enabled=false'
        raise "Champs additifs : enforcing/helper inchangés attendus" unless add_meta44[:enforcing] == 'true' && add_meta44[:helper_ready] == 'true'

        # Schémas non pris en charge : toujours UNKNOWN, jamais d'élargissement anticipé.
        ['0', '3', '"2"', '2.5', 'null'].each do |bad_schema|
          bad44 = vpnb44.parse_status(base44.sub('"schemaVersion":2', "\"schemaVersion\":#{bad_schema}"))
          raise "schemaVersion #{bad_schema} doit rester UNKNOWN" unless bad44[:state] == :unknown && bad44[:format_unverified] && bad44[:parse_error] == :unsupported_schema
        end
        # La constante est définie dans `class << self` : portée singleton.
        raise "KNOWN_STATUS_SCHEMAS ne doit pas être élargi sans preuve" unless vpnb44.singleton_class.const_get(:KNOWN_STATUS_SCHEMAS) == [1, 2]

        # Enveloppe : ok:false et JSON invalide -> UNKNOWN, aucun repli texte pour status.
        raise "status ok:false -> UNKNOWN" unless vpnb44.parse_status('{"ok":false,"error":{"code":"helper_not_ready"}}')[:state] == :unknown
        raise "status JSON invalide -> UNKNOWN" unless vpnb44.parse_status('not json')[:parse_error] == :invalid_json

        # routes.active : destination seule, champs additifs ignorés, doublons fusionnés, IPv6 conservée.
        routes44 = '{"ok":true,"result":{"activeRoutes":[{"destination":"198.51.100.7","gateway":"192.168.1.1","source":"rule:process","extra":{"egress":"tailscale"}},{"destination":"198.51.100.7","gateway":"10.0.0.1","source":"dup"},{"destination":"2001:db8::/32","gateway":"fe80::1","source":"geoip"},{"destination":42,"gateway":"192.168.1.1","source":"num"},{"gateway":"192.168.1.9","source":"sans destination"},"texte"]},"v":1}'
        ips44 = vpnb44.extract_active_route_addresses(routes44).map(&:to_string).sort
        expected44 = ['198.51.100.7', IPAddr.new('2001:db8::/32').to_string].sort
        raise "routes.active : destinations attendues #{expected44.inspect}, obtenu #{ips44.inspect}" unless ips44 == expected44
        raise "routes.active : gateway/source jamais destination" if ips44.include?('192.168.1.1') || ips44.include?('10.0.0.1') || ips44.include?('192.168.1.9')
        raise "routes.active : liste vide -> aucune destination" unless vpnb44.extract_active_route_addresses('{"ok":true,"result":{"activeRoutes":[]},"v":1}').empty?
        raise "routes.active : ok:true sans liste -> aucune destination inventée" unless vpnb44.extract_active_route_addresses('{"ok":true,"result":{"activeRoutes":null},"v":1}').empty?
        raise "routes.active : ok:false -> vide" unless vpnb44.extract_active_route_addresses('{"ok":false,"error":{"code":"paused"}}').empty?

        tests_passed += 1
        puts "✅ Lot 44 : veille amont, champs additifs ignorés, schémas 1/2 seuls, routes.active strict : PASS"
      rescue StandardError => e
        tests_failed += 1
        puts "❌ Lot 44 : veille amont / champs additifs : FAIL (#{e.message})"
      end

      # 45. Fixtures RÉELLES (iMac, VPN Bypass 6.3.2, 2026-11-29) : status, routes.active, why.
      begin
        src45 = VPNChecker::Infrastructure::VPNBypassSource
        status45 = <<~'JSON'.strip
          {"ok":true,"result":{"defaultRouteId":"DB08376B-8812-4F76-A236-7C698580A0CE","mode":"bypass","routes":[{"egress":"vpnDefault","enabled":true,"hasPassword":false,"hasProxyUser":false,"id":"DB08376B-8812-4F76-A236-7C698580A0CE","name":"Corporate VPN"},{"egress":"direct","enabled":true,"hasPassword":false,"hasProxyUser":false,"id":"3A334E14-A8DE-480B-A994-05A9C9952E3B","name":"Direct"}],"runtime":{"appVersion":"6.3.2","enforcedRouteCount":30,"enforcing":true,"flowEngine":{"enabled":false,"state":"off"},"helperReady":true,"helperState":"Assistant installé","vpnConnected":true,"vpnInterface":"utun10","vpnType":"OpenVPN"},"schemaVersion":2,"supportedVersion":1},"v":1}
        JSON
        routes45 = <<~'JSON'.strip
          {"ok":true,"result":{"activeRoutes":[{"destination":"145.226.174.166","gateway":"192.168.1.1","source":"cic.fr"},{"destination":"87.98.187.73","gateway":"192.168.1.1","source":"ants.gouv.fr"},{"destination":"145.242.11.100","gateway":"192.168.1.1","source":"impots.gouv.fr"},{"destination":"188.231.111.40","gateway":"192.168.1.1","source":"lassuranceretraite.fr"},{"destination":"212.194.219.74","gateway":"192.168.1.1","source":"info-retraite.fr"},{"destination":"160.92.168.33","gateway":"192.168.1.1","source":"service-public.fr"},{"destination":"89.31.147.88","gateway":"192.168.1.1","source":"ameli.fr"},{"destination":"195.182.17.122","gateway":"192.168.1.1","source":"agirc-arrco.fr"},{"destination":"45.60.39.39","gateway":"192.168.1.1","source":"franceconnect.gouv.fr"},{"destination":"158.191.172.47","gateway":"192.168.1.1","source":"credit-agricole.fr"},{"destination":"91.132.254.172","gateway":"192.168.1.1","source":"club-services.fr"},{"destination":"213.30.175.130","gateway":"192.168.1.1","source":"noreade.fr"},{"destination":"151.101.67.42","gateway":"192.168.1.1","source":"thefork.fr"},{"destination":"192.168.0.1","gateway":"192.168.1.1","source":"192.168.0.1"},{"destination":"84.17.60.209","gateway":"192.168.1.1","source":"ecoledirecte.com"},{"destination":"141.94.55.212","gateway":"192.168.1.1","source":"hautsdefrance.fr"},{"destination":"193.58.233.119","gateway":"192.168.1.1","source":"cfecgc.org"},{"destination":"104.17.146.11","gateway":"192.168.1.1","source":"fr.igraal.com"},{"destination":"141.101.90.104","gateway":"192.168.1.1","source":"cfe-cgc.ilucca.net"},{"destination":"40.126.31.131","gateway":"192.168.1.1","source":"login.live.com"},{"destination":"91.132.254.172","gateway":"192.168.1.1","source":"app.club-services.fr"},{"destination":"141.101.90.107","gateway":"192.168.1.1","source":"cfe-cgc.ilucca.net"},{"destination":"141.101.90.105","gateway":"192.168.1.1","source":"cfe-cgc.ilucca.net"},{"destination":"141.101.90.106","gateway":"192.168.1.1","source":"cfe-cgc.ilucca.net"},{"destination":"45.60.33.39","gateway":"192.168.1.1","source":"franceconnect.gouv.fr"},{"destination":"151.101.3.42","gateway":"192.168.1.1","source":"thefork.fr"},{"destination":"151.101.131.42","gateway":"192.168.1.1","source":"thefork.fr"},{"destination":"151.101.195.42","gateway":"192.168.1.1","source":"thefork.fr"},{"destination":"95.100.104.75","gateway":"192.168.1.1","source":"fr.hotels.com"},{"destination":"95.100.104.70","gateway":"192.168.1.1","source":"fr.hotels.com"},{"destination":"95.100.104.73","gateway":"192.168.1.1","source":"fr.hotels.com"}]},"v":1}
        JSON
        why45 = <<~'JSON'.strip
          {"ok":true,"result":{"why":{"addresses":["145.226.174.166"],"canAdd":false,"checks":[{"address":"145.226.174.166","answer":"connected","gateway":"192.168.1.1","interface":"en1","latencyMs":12.278131,"routeInterface":"en1","sourceAddress":"192.168.1.18","verdict":"ok"}],"control":{"address":"192.0.2.1","answer":"notTried","gateway":"10.96.0.1","interface":"utun10","routeInterface":"utun10","sourceAddress":"10.96.0.18"},"entry":"cic.fr","expected":"physical","host":"cic.fr","match":"route","mode":"bypass","routedDestination":"145.226.174.166","summary":"cic.fr est dans votre liste, et son adresse 145.226.174.166 a une route. La vérification l’a vu sortir par en1, et il a répondu sur le port 443.","verdict":"ok"}},"v":1}
        JSON

        # status réel
        st45 = src45.parse_status(status45)
        raise "status réel : état détecté attendu" unless st45[:state] == :detected && st45[:schema_version] == 2 && st45[:format_unverified] == false
        raise "status réel : mode/profil" unless st45[:mode] == 'bypass' && st45[:active_profile] == 'Corporate VPN'
        raise "status réel : tunnel/app" unless st45[:vpn_interface] == 'utun10' && st45[:vpn_type] == 'OpenVPN' && st45[:app_version] == '6.3.2'
        raise "status réel : enforcement/helper" unless st45[:enforcing] == 'true' && st45[:helper_ready] == 'true' && st45[:vpn_connected] == 'true' && st45[:helper_state] == 'Assistant installé'
        raise "status réel : 30 routes appliquées" unless st45[:route_count] == 30
        raise "status réel : engine_state typé attendu" unless st45[:engine_state] == 'flowEngine off, enabled=false'
        # Formes non observées -> nil, jamais déduites.
        no_engine = src45.parse_status(status45.sub(',"flowEngine":{"enabled":false,"state":"off"}', ''))
        raise "flowEngine absent -> engine_state nil" unless no_engine[:state] == :detected && no_engine[:engine_state].nil?
        raise "enabled non booléen -> nil" unless src45.parse_status(status45.sub('"enabled":false', '"enabled":"no"'))[:engine_state].nil?
        raise "state avec caractère de menu -> nil" unless src45.parse_status(status45.sub('"state":"off"', '"state":"of|f"'))[:engine_state].nil?
        raise "state non texte -> nil" unless src45.parse_status(status45.sub('"state":"off"', '"state":7'))[:engine_state].nil?
        raise "flowEngine actif rapporté tel quel" unless src45.parse_status(status45.sub('"enabled":false,"state":"off"', '"enabled":true,"state":"on"'))[:engine_state] == 'flowEngine on, enabled=true'

        # routes.active réel : 31 entrées, 30 destinations uniques == enforcedRouteCount.
        route_ips45 = src45.extract_active_route_addresses(routes45)
        route_strings45 = route_ips45.map(&:to_string)
        raise "routes.active réel : 30 destinations uniques attendues (obtenu #{route_ips45.size})" unless route_ips45.size == 30
        raise "routes.active réel : cohérence avec enforcedRouteCount" unless route_ips45.size == st45[:route_count]
        raise "routes.active réel : LAN 192.168.0.1 conservée" unless route_strings45.include?('192.168.0.1')
        raise "routes.active réel : la gateway ne devient jamais destination" if route_strings45.include?('192.168.1.1')
        raise "routes.active réel : destination déclarée" unless src45.declared?(route_ips45, '145.226.174.166')
        raise "routes.active réel : destination non déclarée" if src45.declared?(route_ips45, '8.8.8.8')

        # why réel : analyse stricte + lecture du plugin.
        wy45 = src45.parse_why(why45)
        raise "why réel : état détecté attendu" unless wy45[:state] == :detected && wy45[:host] == 'cic.fr'
        raise "why réel : champs" unless wy45[:expected] == 'physical' && wy45[:match] == 'route' && wy45[:mode] == 'bypass' && wy45[:verdict] == 'ok'
        raise "why réel : adresses" unless wy45[:addresses] == ['145.226.174.166']
        raise "why réel : un contrôle de chemin attendu" unless wy45[:checks].size == 1
        chk45 = wy45[:checks].first
        raise "why réel : interface/route" unless chk45[:interface] == 'en1' && chk45[:route_interface] == 'en1' && chk45[:gateway] == '192.168.1.1' && chk45[:answer] == 'connected'
        raise "why réel : latence" unless chk45[:latency_ms].is_a?(Float) && (chk45[:latency_ms] - 12.278131).abs < 1e-6
        raise "why réel : témoin" unless wy45[:control_interface] == 'utun10' && wy45[:control_answer] == 'notTried'
        raise "why réel : lecture plugin cohérente attendue" unless src45.why_cross_check(wy45)[0] == :consistent
        # Anomalie : sortie par un tunnel alors que « physical » est annoncé.
        anomaly45 = src45.parse_why(why45.sub('"interface":"en1"', '"interface":"utun10"'))
        raise "why : sortie utun avec route physique -> anomalie" unless src45.why_cross_check(anomaly45)[0] == :anomaly
        mismatch45 = src45.parse_why(why45.sub('"routeInterface":"en1"', '"routeInterface":"en0"'))
        raise "why : interface ≠ route -> anomalie" unless src45.why_cross_check(mismatch45)[0] == :anomaly
        # Valeurs non fixturées : non interprétées, jamais déduites.
        raise "why : route attendue non fixturée -> UNKNOWN" unless src45.why_cross_check(src45.parse_why(why45.sub('"expected":"physical"', '"expected":"vpn"')))[0] == :unknown
        raise "why : aucun contrôle -> UNKNOWN" unless src45.why_cross_check(src45.parse_why(why45.sub(/"checks":\[.*?\],"control"/, '"checks":[],"control"')))[0] == :unknown
        raise "why : interface absente -> UNKNOWN" unless src45.why_cross_check(src45.parse_why(why45.sub('"interface":"en1",', '')))[0] == :unknown
        # Enveloppes invalides -> UNKNOWN.
        raise "why : ok:false -> UNKNOWN" unless src45.parse_why('{"ok":false,"error":{"code":"paused"}}')[:state] == :unknown
        raise "why : JSON invalide -> UNKNOWN" unless src45.parse_why('pas du json')[:parse_error] == :invalid_json
        raise "why : result.why absent -> UNKNOWN" unless src45.parse_why('{"ok":true,"result":{},"v":1}')[:parse_error] == :missing_why
        raise "why : structure invalide -> UNKNOWN" unless src45.parse_why('{"ok":true,"result":{"why":{"host":"x","checks":"non"}},"v":1}')[:parse_error] == :invalid_structure
        raise "why : CLI absente -> UNKNOWN" unless src45.why_cross_check({ state: :not_detected })[0] == :unknown

        # why / run_why_check : exécuteur injecté, hôte validé, aucun appel réseau dans les tests.
        stub45 = -> { { stdout: why45, success: true } }
        raise "why(): analyse via runner" unless src45.why('CIC.fr', runner: stub45)[:state] == :detected
        ['-x', 'a b', 'cic.fr;ls', '', nil, '.cic.fr'].each do |bad_host|
          raise "why(): hôte invalide #{bad_host.inspect} doit être refusé" unless src45.why(bad_host, runner: stub45)[:parse_error] == :invalid_host
        end
        raise "why(): sortie vide -> UNKNOWN" unless src45.why('cic.fr', runner: -> { { stdout: '', success: false } })[:parse_error] == :command_failed
        report45 = src45.run_why_check('cic.fr', runner: stub45)
        raise "why-check : bilan attendu" unless report45.any? { |line| line.include?('Bilan : 1 cohérent(s), 0 anomalie(s) à expliquer, 0 non vérifiable(s).') }
        raise "why-check : verdict amont affiché sans être repris" unless report45.any? { |line| line.include?('verdict amont (why) : ok') && line.include?('jamais repris par le plugin') }
        raise "why-check : ligne du contrôle de chemin" unless report45.any? { |line| line.include?('145.226.174.166 → en1 (route en1) via 192.168.1.1') && line.include?('12.3 ms') }
        all45 = src45.run_why_check(nil, runner: stub45)
        raise "why-check : liste blanche complète" unless all45.any? { |line| line.include?("Bilan : #{VPNChecker::TRUSTED_WHITELIST.size} cohérent(s)") }
        anomaly_report45 = src45.run_why_check('cic.fr', runner: -> { { stdout: why45.sub('"interface":"en1"', '"interface":"utun10"'), success: true } })
        raise "why-check : anomalie comptée" unless anomaly_report45.any? { |line| line.include?('1 anomalie(s) à expliquer') }

        tests_passed += 1
        puts "✅ Lot 45 : fixtures réelles status / routes.active / why, engine_state typé, why-check : PASS"
      rescue StandardError => e
        tests_failed += 1
        puts "❌ Lot 45 : fixtures réelles / why-check : FAIL (#{e.message})"
      end

      # 46. v6.2.9 : why-check détaillé (adresses par tunnel, corrélation routes.active),
      #     ellipse sur frontières de mots, libellé moteur.
      begin
        src46 = VPNChecker::Infrastructure::VPNBypassSource
        # Fixture RÉELLE (iMac, VPN Bypass 6.3.2, 2026-11-29) : `vpnb --json why fr.hotels.com`.
        hotels46 = <<~'JSON'.strip
          {"ok":true,"result":{"why":{"addresses":["2.16.106.197","23.0.174.97","23.0.174.83"],"canAdd":false,"checks":[{"address":"2.16.106.197","answer":"connected","gateway":"192.168.1.1","interface":"en1","latencyMs":34.067103,"routeInterface":"en1","sourceAddress":"192.168.1.18","verdict":"ok"},{"address":"23.0.174.97","answer":"connected","gateway":"10.96.0.1","interface":"utun10","latencyMs":21.98714,"routeInterface":"utun10","sourceAddress":"10.96.0.18","verdict":"wrongWay"},{"address":"23.0.174.83","answer":"connected","gateway":"10.96.0.1","interface":"utun10","latencyMs":22.082795,"routeInterface":"utun10","sourceAddress":"10.96.0.18","verdict":"wrongWay"}],"control":{"address":"192.0.2.1","answer":"notTried","gateway":"10.96.0.1","interface":"utun10","routeInterface":"utun10","sourceAddress":"10.96.0.18"},"entry":"fr.hotels.com","expected":"physical","host":"fr.hotels.com","match":"route","mode":"bypass","routedDestination":"2.16.106.197","summary":"fr.hotels.com est dans votre liste, et son adresse 2.16.106.197 a une route. Mais la vérification l’a vu sortir par utun10, un tunnel, au lieu de contourner le VPN.","verdict":"wrongWay"}},"v":1}
        JSON
        meta46 = src46.parse_why(hotels46)
        raise "why hotels : état détecté attendu" unless meta46[:state] == :detected && meta46[:verdict] == 'wrongWay' && meta46[:checks].size == 3
        raise "why hotels : routedDestination / canAdd" unless meta46[:routed_destination] == '2.16.106.197' && meta46[:can_add] == false
        raise "why hotels : adresses" unless meta46[:addresses] == ['2.16.106.197', '23.0.174.97', '23.0.174.83']
        raise "why hotels : une seule adresse routée en physique" unless meta46[:checks].count { |check| check[:interface] == 'en1' } == 1
        cross46 = src46.why_cross_check(meta46)
        raise "why hotels : anomalie 2/3 attendue (#{cross46.inspect})" unless cross46[0] == :anomaly && cross46[1].start_with?('2/3 adresse(s) sortent par un tunnel')

        declared46 = ['95.100.104.75', '2.16.106.197'].map { |ip| IPAddr.new(ip) }
        lines46 = src46.why_report_lines(meta46, cross46, 'fr.hotels.com', declared46)
        raise "routes.active : adresse physique présente" unless lines46.any? { |line| line.include?('2.16.106.197 → en1') && line.include?('routes.active : présente') }
        raise "routes.active : deux adresses tunnel absentes" unless lines46.count { |line| line.include?('→ utun10') && line.include?('routes.active : absente') } == 2
        raise "corrélation : ligne attendue" unless lines46.any? { |line| line.include?('corrélation routes.active : 2 adresse(s) sortie(s) par le tunnel absente(s) de routes.active, 0 présente(s)') && line.include?('cause non prouvée') }
        raise "verdict amont wrongWay affiché tel quel" unless lines46.any? { |line| line.include?('verdict amont (why) : wrongWay') && line.include?('jamais repris par le plugin') }
        raise "adresse routée (why) affichée" unless lines46.any? { |line| line.include?('adresse routée (why) : 2.16.106.197') }
        raise "sans routes.active : aucune mention" if src46.why_report_lines(meta46, cross46, 'fr.hotels.com', nil).any? { |line| line.include?('routes.active') }
        raise "liste vide = corrélation inconnue" if src46.why_report_lines(meta46, cross46, 'fr.hotels.com', []).any? { |line| line.include?('routes.active') }
        raise "address_route_state : inconnue sans liste" unless src46.address_route_state(nil, '1.1.1.1') == :unknown && src46.address_route_state([], '1.1.1.1') == :unknown
        raise "address_route_state : adresse illisible" unless src46.address_route_state(declared46, 'pas une ip') == :unknown
        raise "address_route_state : absente / présente" unless src46.address_route_state(declared46, '23.0.174.97') == :absent && src46.address_route_state(declared46, '2.16.106.197') == :present

        stub46 = -> { { stdout: hotels46, success: true } }
        report46 = src46.run_why_check('fr.hotels.com', runner: stub46, declared: declared46)
        raise "bilan anomalie attendu" unless report46.any? { |line| line.include?('Bilan : 0 cohérent(s), 1 anomalie(s) à expliquer, 0 non vérifiable(s).') }
        raise "ligne À examiner attendue" unless report46.include?('À examiner : fr.hotels.com')
        raise "routes.active lu : en-tête attendu" unless report46.any? { |line| line.include?('routes.active lu : 2 destination(s)') }
        blind46 = src46.run_why_check('fr.hotels.com', runner: stub46)
        raise "runner injecté : aucune lecture CLI de routes.active" if blind46.any? { |line| line.include?('routes.active') }
        ok46 = src46.run_why_check('cic.fr', runner: -> { { stdout: hotels46.gsub('utun10', 'en1'), success: true } }, declared: declared46)
        raise "aucune anomalie : pas de ligne À examiner" if ok46.any? { |line| line.start_with?('À examiner') }
        raise "aucune anomalie : bilan cohérent" unless ok46.any? { |line| line.include?('Bilan : 1 cohérent(s), 0 anomalie(s) à expliquer') }

        # Libellé moteur.
        raise "engine_label : libellé sans double parenthèse" unless src46.engine_label({ 'enabled' => false, 'state' => 'off' }) == 'flowEngine off, enabled=false'
        raise "engine_label : forme inconnue -> nil" unless src46.engine_label({ 'enabled' => 'x', 'state' => 'off' }).nil? && src46.engine_label(nil).nil?

        # Ellipse : début ET fin conservés, coupure sur des mots, longueur bornée.
        xr46 = VPNChecker::Renderers::XbarRenderer
        split46 = '🟢 39 route(s) hôte publique(s) corrélée(s) à VPN Bypass • 1 route(s) LAN privée(s) annoncée(s) et présente(s)'
        clipped46 = xr46.send(:summary_clip, split46)
        raise "ellipse Split : attendu « #{clipped46} »" unless clipped46 == '🟢 39 route(s) hôte publique(s) … annoncée(s) et présente(s)'
        raise "ellipse : plus de coupure dans une parenthèse" if clipped46.include?('corrélée(…')
        raise "ellipse : texte court inchangé" unless xr46.send(:summary_clip, 'court') == 'court'
        ks46 = 'Kill Switch: Non vérifiable — PF illisible sans root et comportement après coupure non prouvé (netstat seul)'
        ks_clipped46 = xr46.send(:summary_clip, ks46)
        raise "ellipse : début et fin conservés" unless ks_clipped46.start_with?('Kill Switch: Non vérifiable') && ks_clipped46.end_with?('(netstat seul)') && ks_clipped46.length <= 68
        ['x' * 100, ('mot ' * 40).strip, 'é' * 90].each do |long46|
          c46 = xr46.send(:summary_clip, long46)
          raise "ellipse : longueur #{c46.length} > 68 pour #{long46[0, 8].inspect}" unless c46.length <= 68 && c46.include?('…')
        end
        raise "ellipse : max personnalisé respecté" unless xr46.send(:summary_clip, ('mot ' * 60).strip, 110).length <= 110

        tests_passed += 1
        puts "✅ Lot 46 : why-check détaillé, corrélation routes.active, ellipse, libellé moteur : PASS"
      rescue StandardError => e
        tests_failed += 1
        puts "❌ Lot 46 : why-check détaillé / ellipse : FAIL (#{e.message})"
      end

      # 47. Fixture RÉELLE d'erreur CLI (iMac, 2026-11-29) : `vpnb --json why login.live.com` -> timeout.
      begin
        src47 = VPNChecker::Infrastructure::VPNBypassSource
        timeout47 = <<~'JSON'.strip
          {"error":{"code":"timeout","message":"handler did not respond in time"},"ok":false,"v":1}
        JSON
        raise "error_envelope : code timeout attendu" unless src47.error_envelope(timeout47) == 'timeout'
        ['pas du json', '{"ok":true,"result":{}}', '{"ok":false}', '{"ok":false,"error":{"code":"a b"}}',
         '{"ok":false,"error":{"code":"x|y"}}', '{"ok":false,"error":{"code":7}}', '[]', ''].each do |bad47|
          raise "error_envelope : forme non reconnue -> nil (#{bad47.inspect})" unless src47.error_envelope(bad47).nil?
        end
        st47 = src47.parse_status(timeout47)
        raise "status timeout : UNKNOWN + code" unless st47[:state] == :unknown && st47[:parse_error] == :envelope_not_ok && st47[:error_code] == 'timeout'
        raise "status illisible : pas de code" unless src47.parse_status('pas du json')[:error_code].nil?
        wy47 = src47.parse_why(timeout47)
        raise "why timeout : UNKNOWN + code" unless wy47[:state] == :unknown && wy47[:parse_error] == :envelope_not_ok && wy47[:error_code] == 'timeout'
        cross47 = src47.why_cross_check(wy47)
        raise "why timeout : lecture non vérifiable citant l'erreur" unless cross47[0] == :unknown && cross47[1].include?('timeout')
        raise "why() : sortie d'erreur analysée même si la commande échoue" unless src47.why('login.live.com', runner: -> { { stdout: timeout47, success: false } })[:error_code] == 'timeout'
        raise "why() : enveloppe d'erreur sur stderr" unless src47.why('login.live.com', runner: -> { { stdout: '', stderr: timeout47, success: false } })[:error_code] == 'timeout'
        raise "why() : sans sortie -> command_failed sans code" unless src47.why('login.live.com', runner: -> { { stdout: '', success: false } })[:error_code].nil?

        # Libellé du menu.
        renderer47 = VPNChecker::Renderers::XbarRenderer
        lbl47 = renderer47.vpnb_bypass_label({ state: :unknown, status_error: :command_failed, error_code: 'timeout' })
        raise "libellé : sans réponse + code" unless lbl47.start_with?('🟡') && lbl47.include?('sans réponse') && lbl47.include?('(erreur : timeout)')
        lbl47b = renderer47.vpnb_bypass_label({ state: :unknown, parse_error: :envelope_not_ok, error_code: 'timeout' })
        raise "libellé : enveloppe d'erreur = sans réponse, pas illisible" unless lbl47b.include?('sans réponse') && !lbl47b.include?('illisible')
        raise "libellé : sans code inchangé" unless renderer47.vpnb_bypass_label({ state: :unknown, status_error: :command_failed }) == '🟡 status vpnb sans réponse'
        raise "libellé : JSON invalide inchangé" unless renderer47.vpnb_bypass_label({ state: :unknown, parse_error: :invalid_json }).include?('illisible')

        # why-check : interruption après 2 erreurs consécutives.
        err_report47 = src47.run_why_check(nil, runner: -> { { stdout: timeout47, success: false } })
        skipped47 = VPNChecker::TRUSTED_WHITELIST.size - 2
        raise "why-check : interruption attendue" unless err_report47.include?("Interrompu après 2 erreurs consécutives de VPN Bypass (timeout) : #{skipped47} site(s) non testé(s).")
        raise "why-check : bilan sur les 2 sites testés" unless err_report47.any? { |line| line.include?('Bilan : 0 cohérent(s), 0 anomalie(s) à expliquer, 2 non vérifiable(s).') }
        raise "why-check : seulement 2 sites analysés" unless err_report47.count { |line| line.start_with?('⚪ ') } == 2
        # Une réponse valide intercalée remet le compteur à zéro : aucune interruption.
        ok_min47 = '{"ok":true,"result":{"why":{"host":"x","checks":[]}},"v":1}'
        seq47 = 0
        alt47 = lambda do
          seq47 += 1
          { stdout: (seq47.odd? ? timeout47 : ok_min47), success: true }
        end
        alt_report47 = src47.run_why_check(nil, runner: alt47)
        raise "why-check : pas d'interruption avec réponses intercalées" if alt_report47.any? { |line| line.start_with?('Interrompu') }
        raise "why-check : les 20 sites sont analysés" unless alt_report47.count { |line| line.start_with?('⚪ ') } == VPNChecker::TRUSTED_WHITELIST.size
        # Un seul site demandé : jamais d'interruption (rien à sauter).
        one47 = src47.run_why_check('login.live.com', runner: -> { { stdout: timeout47, success: false } })
        raise "why-check : un seul site, pas d'interruption" if one47.any? { |line| line.start_with?('Interrompu') }

        tests_passed += 1
        puts "✅ Lot 47 : enveloppe d'erreur CLI réelle (timeout), libellé, interruption why-check : PASS"
      rescue StandardError => e
        tests_failed += 1
        puts "❌ Lot 47 : enveloppe d'erreur CLI / interruption why-check : FAIL (#{e.message})"
      end

      # 48. Délai du PLUGIN (Timeout de CommandExecutor) distingué d'une erreur renvoyée par la CLI.
      begin
        src48 = VPNChecker::Infrastructure::VPNBypassSource
        raise "plugin_timeout? : Timeout seul" unless src48.plugin_timeout?({ stdout: '', stderr: 'Timeout', success: false })
        raise "plugin_timeout? : Timeout avec détail" unless src48.plugin_timeout?({ stdout: '', stderr: 'Timeout: lecture', success: false })
        raise "plugin_timeout? : autre erreur" if src48.plugin_timeout?({ stdout: '', stderr: 'error: timeout: handler did not respond in time', success: false })
        raise "plugin_timeout? : succès" if src48.plugin_timeout?({ stdout: '{}', stderr: '', success: true })
        raise "plugin_timeout? : entrée invalide" if src48.plugin_timeout?(nil) || src48.plugin_timeout?({})

        # why() : délai plugin = pas de sortie + « Timeout ».
        wt48 = src48.why('login.live.com', runner: -> { { stdout: '', stderr: 'Timeout', success: false } })
        raise "why() : délai plugin" unless wt48[:state] == :unknown && wt48[:parse_error] == :command_failed && wt48[:timed_out] == true && wt48[:error_code].nil?
        raise "why() : autre échec sans délai plugin" unless src48.why('login.live.com', runner: -> { { stdout: '', stderr: 'autre', success: false } })[:timed_out] == false
        cross48 = src48.why_cross_check(wt48)
        raise "why_cross_check : délai plugin cité" unless cross48[0] == :unknown && cross48[1].include?('délai plugin dépassé (8 s)')
        err48 = src48.why_cross_check({ state: :unknown, parse_error: :envelope_not_ok, error_code: 'timeout' })
        raise "why_cross_check : erreur CLI distincte du délai plugin" unless err48[1].include?('erreur (timeout)') && !err48[1].include?('délai plugin')

        # why-check : interruption sur délais plugin consécutifs.
        report48 = src48.run_why_check(nil, runner: -> { { stdout: '', stderr: 'Timeout', success: false } })
        skipped48 = VPNChecker::TRUSTED_WHITELIST.size - 2
        raise "why-check : interruption sur délais plugin" unless report48.include?("Interrompu après 2 erreurs consécutives de VPN Bypass (délai dépassé) : #{skipped48} site(s) non testé(s).")
        raise "why-check : seulement 2 sites analysés" unless report48.count { |line| line.start_with?('⚪ ') } == 2

        # Libellé du menu.
        renderer48 = VPNChecker::Renderers::XbarRenderer
        lbl48 = renderer48.vpnb_bypass_label({ state: :unknown, status_error: :command_failed, timed_out: true })
        raise "libellé : délai plugin" unless lbl48.start_with?('🟡') && lbl48.include?('sans réponse') && lbl48.include?('(délai plugin 1,5 s dépassé)')
        lbl48b = renderer48.vpnb_bypass_label({ state: :unknown, status_error: :command_failed, timed_out: true, error_code: 'timeout' })
        raise "libellé : l'erreur CLI reste prioritaire" unless lbl48b.include?('(erreur : timeout)') && !lbl48b.include?('délai plugin')
        raise "libellé : sans précision inchangé" unless renderer48.vpnb_bypass_label({ state: :unknown, status_error: :command_failed }) == '🟡 status vpnb sans réponse'
        raise "libellé : timed_out faux inchangé" unless renderer48.vpnb_bypass_label({ state: :unknown, status_error: :command_failed, timed_out: false }) == '🟡 status vpnb sans réponse'

        tests_passed += 1
        puts "✅ Lot 48 : délai plugin distingué d'une erreur CLI (libellé, why, why-check) : PASS"
      rescue StandardError => e
        tests_failed += 1
        puts "❌ Lot 48 : délai plugin / erreur CLI : FAIL (#{e.message})"
      end

      # 49. Fixture RÉELLE (iMac, VPN Bypass 6.3.2, 2026-11-29) : helper non autorisé par macOS.
      begin
        src49 = VPNChecker::Infrastructure::VPNBypassSource
        helper49 = <<~'JSON'.strip
          {"ok":true,"result":{"defaultRouteId":"DB08376B-8812-4F76-A236-7C698580A0CE","mode":"bypass","routes":[{"egress":"vpnDefault","enabled":true,"hasPassword":false,"hasProxyUser":false,"id":"DB08376B-8812-4F76-A236-7C698580A0CE","name":"Corporate VPN"},{"egress":"direct","enabled":true,"hasPassword":false,"hasProxyUser":false,"id":"3A334E14-A8DE-480B-A994-05A9C9952E3B","name":"Direct"}],"runtime":{"appVersion":"6.3.2","enforcedRouteCount":0,"enforcing":false,"flowEngine":{"enabled":false,"state":"off"},"helperReady":false,"helperState":"Erreur : Activez VPN Bypass dans Réglages du système → Général → Ouverture","vpnConnected":true,"vpnInterface":"utun10","vpnType":"OpenVPN"},"schemaVersion":2,"supportedVersion":1},"v":1}
        JSON
        st49 = src49.parse_status(helper49)
        raise "helper non autorisé : état détecté attendu" unless st49[:state] == :detected && st49[:schema_version] == 2 && st49[:format_unverified] == false
        raise "helper non autorisé : 0 route, enforcement faux" unless st49[:route_count] == 0 && st49[:count] == 0 && st49[:enforcing] == 'false'
        raise "helper non autorisé : helper non prêt" unless st49[:helper_ready] == 'false'
        raise "helper non autorisé : texte du helper conservé tel quel" unless st49[:helper_state] == 'Erreur : Activez VPN Bypass dans Réglages du système → Général → Ouverture'
        raise "helper non autorisé : tunnel observé" unless st49[:vpn_connected] == 'true' && st49[:vpn_interface] == 'utun10' && st49[:vpn_type] == 'OpenVPN' && st49[:active_profile] == 'Corporate VPN'
        raise "helper non autorisé : moteur" unless st49[:engine_state] == 'flowEngine off, enabled=false'
        raise "helper non autorisé : pas de kill-switch ni de pause déduits" unless st49[:kill_switch].nil? && st49[:paused].nil?

        # Le libellé ne confirme jamais rien dans cet état.
        lbl49 = VPNChecker::Renderers::XbarRenderer.vpnb_bypass_label(st49.merge(active_route_count: 0))
        raise "libellé : jamais 🟢 sans helper prêt" unless lbl49.start_with?('🟡')
        raise "libellé : helper non prêt explicite" unless lbl49.include?('helper non prêt') && lbl49.include?('enforcement non confirmé')
        raise "libellé : tunnel et 0 route" unless lbl49.include?('utun10') && lbl49.include?('0 route')
        # Variante : helper prêt + enforcement actif + routes -> confirmé (🟢), preuve que seul l'état change le libellé.
        ready49 = src49.parse_status(helper49.sub('"enforcedRouteCount":0', '"enforcedRouteCount":30').sub('"enforcing":false', '"enforcing":true').sub('"helperReady":false', '"helperReady":true'))
        raise "variante helper prêt : routes appliquées" unless ready49[:helper_ready] == 'true' && ready49[:enforcing] == 'true' && ready49[:route_count] == 30
        raise "variante helper prêt : libellé confirmé" unless VPNChecker::Renderers::XbarRenderer.vpnb_bypass_label(ready49.merge(active_route_count: 30)).start_with?('🟢')

        tests_passed += 1
        puts "✅ Lot 49 : fixture réelle helper non autorisé (0 route, jamais confirmé) : PASS"
      rescue StandardError => e
        tests_failed += 1
        puts "❌ Lot 49 : helper non autorisé : FAIL (#{e.message})"
      end

      # 50. why-check : contexte VPN Bypass (contournement non appliqué). v6.3.4.
      begin
        src50 = VPNChecker::Infrastructure::VPNBypassSource
        status_json50 = lambda do |enforced, enforcing, ready|
          JSON.generate({
            'ok' => true, 'v' => 1,
            'result' => {
              'defaultRouteId' => 'a', 'mode' => 'bypass',
              'routes' => [{ 'id' => 'a', 'name' => 'Corporate VPN', 'egress' => 'vpnDefault', 'enabled' => true }],
              'runtime' => { 'appVersion' => '6.3.2', 'enforcedRouteCount' => enforced, 'enforcing' => enforcing,
                             'helperReady' => ready, 'helperState' => ready ? 'ok' : 'Erreur : non autorisé',
                             'vpnConnected' => true, 'vpnInterface' => 'utun10', 'vpnType' => 'OpenVPN' },
              'schemaVersion' => 2, 'supportedVersion' => 1
            }
          })
        end
        off50 = src50.parse_status(status_json50.call(0, false, false))
        on50 = src50.parse_status(status_json50.call(30, true, true))
        raise "statuts de test : états détectés" unless off50[:state] == :detected && on50[:state] == :detected

        # why_context
        raise "contexte : sans statut -> rien" unless src50.why_context(nil) == [[], false]
        unk50 = src50.why_context({ state: :unknown })
        raise "contexte : statut illisible non interprétable" unless unk50[1] == false && unk50[0].first.include?('non lisible')
        ctx_off50 = src50.why_context(off50)
        raise "contexte : contournement non appliqué" unless ctx_off50[1] == true && ctx_off50[0].size == 1
        ['enforcing=false', 'helper non prêt', '0 route appliquée'].each do |reason50|
          raise "contexte : raison #{reason50} attendue" unless ctx_off50[0].first.include?(reason50)
        end
        raise "contexte : état normal -> rien" unless src50.why_context(on50) == [[], false]
        paused50 = src50.why_context({ state: :detected, enforcing: 'true', helper_ready: 'true', route_count: 5, paused: 'true' })
        raise "contexte : pause" unless paused50[1] == true && paused50[0].first.include?('routing en pause')

        # why-check avec contexte. Fixture RECONSTITUÉE d'après la sortie why-check du 2026-11-29 (cic.fr, sortie tunnel).
        tunnel50 = JSON.generate({
          'ok' => true, 'v' => 1,
          'result' => { 'why' => {
            'host' => 'cic.fr', 'entry' => '*.cic.fr', 'match' => 'wildcard', 'mode' => 'bypass',
            'expected' => 'physical', 'verdict' => 'wrongWay', 'addresses' => ['145.226.174.166'],
            'checks' => [{ 'address' => '145.226.174.166', 'answer' => 'connected', 'gateway' => '10.96.0.1',
                           'interface' => 'utun10', 'latencyMs' => 23.1, 'routeInterface' => 'utun10', 'verdict' => 'wrongWay' }],
            'control' => { 'address' => '192.0.2.1', 'answer' => 'notTried', 'interface' => 'utun10' }
          } }
        })
        stub50 = -> { { stdout: tunnel50, success: true } }
        rep_off50 = src50.run_why_check('cic.fr', runner: stub50, declared: nil, vpnb_status: off50)
        raise "why-check : ligne de contexte" unless rep_off50.any? { |line| line.start_with?('contexte : VPN Bypass n\'applique pas le contournement') }
        raise "why-check : le site reste en anomalie" unless rep_off50.any? { |line| line.start_with?('⚠️ cic.fr') } && rep_off50.any? { |line| line.include?('Bilan : 0 cohérent(s), 1 anomalie(s) à expliquer, 0 non vérifiable(s).') }
        raise "why-check : correspondance wildcard affichée" unless rep_off50.any? { |line| line.include?('entrée: *.cic.fr • correspondance: wildcard') }
        raise "why-check : ligne Lecture" unless rep_off50.any? { |line| line.start_with?('Lecture : écarts cohérents avec un contournement non appliqué') }
        raise "why-check : verdict amont toujours affiché tel quel" unless rep_off50.any? { |line| line.include?('verdict amont (why) : wrongWay') }
        idx_ctx50 = rep_off50.index { |line| line.start_with?('contexte :') }
        raise "why-check : contexte avant les sites" unless idx_ctx50 && idx_ctx50 < rep_off50.index { |line| line.start_with?('⚠️ cic.fr') }

        rep_on50 = src50.run_why_check('cic.fr', runner: stub50, declared: nil, vpnb_status: on50)
        raise "why-check : état normal sans contexte ni lecture" if rep_on50.any? { |line| line.start_with?('contexte :') || line.start_with?('Lecture :') }
        rep_none50 = src50.run_why_check('cic.fr', runner: stub50)
        raise "why-check : runner injecté sans lecture de status" if rep_none50.any? { |line| line.start_with?('contexte :') || line.start_with?('Lecture :') }
        rep_unk50 = src50.run_why_check('cic.fr', runner: stub50, declared: nil, vpnb_status: { state: :unknown })
        raise "why-check : statut illisible, pas de ligne Lecture" if rep_unk50.any? { |line| line.start_with?('Lecture :') }
        raise "why-check : statut illisible signalé" unless rep_unk50.any? { |line| line.start_with?('contexte : état de VPN Bypass non lisible') }
        # Aucun site en anomalie : pas de ligne Lecture même hors contournement.
        ok50 = src50.run_why_check('cic.fr', runner: -> { { stdout: tunnel50.gsub('utun10', 'en1'), success: true } }, declared: nil, vpnb_status: off50)
        raise "why-check : pas de Lecture sans anomalie" if ok50.any? { |line| line.start_with?('Lecture :') }

        tests_passed += 1
        puts "✅ Lot 50 : why-check, contexte VPN Bypass (contournement non appliqué) : PASS"
      rescue StandardError => e
        tests_failed += 1
        puts "❌ Lot 50 : why-check, contexte VPN Bypass : FAIL (#{e.message})"
      end

      # 51. Fixtures RÉELLES (iMac, VPN Bypass 6.3.2, 2026-11-29 20:55) : état nominal + routes.active TEXTE.
      begin
        src51 = VPNChecker::Infrastructure::VPNBypassSource
        nominal51 = <<~'JSON'.strip
          {"ok":true,"result":{"defaultRouteId":"DB08376B-8812-4F76-A236-7C698580A0CE","mode":"bypass","routes":[{"egress":"vpnDefault","enabled":true,"hasPassword":false,"hasProxyUser":false,"id":"DB08376B-8812-4F76-A236-7C698580A0CE","name":"Corporate VPN"},{"egress":"direct","enabled":true,"hasPassword":false,"hasProxyUser":false,"id":"3A334E14-A8DE-480B-A994-05A9C9952E3B","name":"Direct"}],"runtime":{"appVersion":"6.3.2","enforcedRouteCount":21,"enforcing":true,"flowEngine":{"enabled":false,"state":"off"},"helperReady":true,"helperState":"Assistant installé","vpnConnected":true,"vpnInterface":"utun10","vpnType":"OpenVPN"},"schemaVersion":2,"supportedVersion":1},"v":1}
        JSON
        routes_text51 = <<~'TXT'
145.226.174.166 -> 192.168.1.1  (cic.fr)
87.98.187.73 -> 192.168.1.1  (ants.gouv.fr)
145.242.11.100 -> 192.168.1.1  (impots.gouv.fr)
188.231.111.40 -> 192.168.1.1  (lassuranceretraite.fr)
212.194.219.74 -> 192.168.1.1  (info-retraite.fr)
160.92.168.33 -> 192.168.1.1  (service-public.fr)
89.31.147.88 -> 192.168.1.1  (ameli.fr)
195.182.17.122 -> 192.168.1.1  (agirc-arrco.fr)
45.60.39.39 -> 192.168.1.1  (franceconnect.gouv.fr)
158.191.172.47 -> 192.168.1.1  (credit-agricole.fr)
91.132.254.172 -> 192.168.1.1  (club-services.fr)
213.30.175.130 -> 192.168.1.1  (noreade.fr)
151.101.67.42 -> 192.168.1.1  (thefork.fr)
192.168.0.1 -> 192.168.1.1  (192.168.0.1)
84.17.60.209 -> 192.168.1.1  (ecoledirecte.com)
141.94.55.212 -> 192.168.1.1  (hautsdefrance.fr)
193.58.233.119 -> 192.168.1.1  (cfecgc.org)
104.17.146.11 -> 192.168.1.1  (fr.igraal.com)
95.100.104.70 -> 192.168.1.1  (fr.hotels.com)
141.101.90.104 -> 192.168.1.1  (cfe-cgc.ilucca.net)
20.190.159.64 -> 192.168.1.1  (login.live.com)
91.132.254.172 -> 192.168.1.1  (app.club-services.fr)
        TXT
        st51 = src51.parse_status(nominal51)
        raise "nominal : état détecté" unless st51[:state] == :detected && st51[:schema_version] == 2
        raise "nominal : helper prêt, enforcement actif, 21 routes" unless st51[:helper_ready] == 'true' && st51[:enforcing] == 'true' && st51[:route_count] == 21
        raise "nominal : texte du helper" unless st51[:helper_state] == 'Assistant installé'
        raise "nominal : moteur" unless st51[:engine_state] == 'flowEngine off, enabled=false'

        # routes.active en texte : destination = 1er jeton ; passerelle et source jamais reprises.
        ips51 = src51.extract_active_route_addresses(routes_text51)
        strings51 = ips51.map(&:to_string)
        raise "routes.active texte : 22 lignes" unless routes_text51.lines.size == 22
        raise "routes.active texte : 21 destinations uniques (obtenu #{ips51.size})" unless ips51.size == 21
        raise "routes.active texte : == enforcedRouteCount" unless ips51.size == st51[:route_count]
        raise "routes.active texte : doublon fusionné" unless strings51.count('91.132.254.172') == 1
        raise "routes.active texte : LAN annoncée comme destination" unless strings51.include?('192.168.0.1')
        raise "routes.active texte : passerelle jamais destination" if strings51.include?('192.168.1.1')
        raise "routes.active texte : sources jamais destinations" if strings51.any? { |ip| ip.start_with?('0.0.0') }
        raise "routes.active texte : destination déclarée" unless src51.declared?(ips51, '145.226.174.166') && src51.declared?(ips51, '95.100.104.70')
        raise "routes.active texte : adresse non annoncée" if src51.declared?(ips51, '95.100.104.73')
        # Texte d'erreur de la CLI (sans --json) : aucune destination inventée.
        raise "routes.active texte d'erreur : aucune destination" unless src51.extract_active_route_addresses("error: timeout: handler did not respond in time\n").empty?

        # clip : frontière de mot si elle est dans le dernier tiers ; coupure franche sinon.
        xr51 = VPNChecker::Renderers::XbarRenderer
        words51 = (['mot'] * 80).join(' ')
        c1 = xr51.clip(words51, 100)
        raise "clip : mots entiers" unless c1.end_with?('mot…') && c1.length <= 100 && !c1.include?('mo…')
        c2 = xr51.clip('abcdefghij ' * 20, 25)
        raise "clip : coupure sur le mot précédent (obtenu #{c2.inspect})" unless c2 == 'abcdefghij abcdefghij…'
        c3 = xr51.clip(('x' * 30) + ' ' + ('y' * 100), 60)
        raise "clip : frontière trop tôt -> coupure franche" unless c3.length == 60 && c3.end_with?('y…')
        raise "clip : texte sans espace inchangé dans son comportement" unless xr51.clip('x' * 500, 320).length == 320
        dns51 = 'relais local (amont non vérifié) • domaines pole-emploi.fr, cic.fr, service-public.fr, ameli.fr, francetravail.fr, lassuranceretraite.fr, caf.fr, gouv.fr, creditmutuel.fr unexpectedlylongtoken'
        c4 = xr51.clip(dns51, 160)
        raise "clip : ligne DNS coupée sur un domaine entier" unless c4.end_with?('creditmutuel.fr…') || c4.end_with?('gouv.fr…') || c4.end_with?('caf.fr…')

        tests_passed += 1
        puts "✅ Lot 51 : fixtures réelles état nominal + routes.active texte, ellipse sur mots : PASS"
      rescue StandardError => e
        tests_failed += 1
        puts "❌ Lot 51 : fixtures réelles nominal / routes texte / clip : FAIL (#{e.message})"
      end

      executed_lots = tests_passed + tests_failed
      if executed_lots == EXPECTED_LOTS
        puts "Garde de couverture : #{executed_lots}/#{EXPECTED_LOTS} lots exécutés."
      else
        tests_failed += 1
        puts "❌ Garde de couverture : #{executed_lots}/#{EXPECTED_LOTS} lots exécutés ; lot manquant ou doublon."
      end

      puts "---"
      puts "Résultats : #{tests_passed} succès, #{tests_failed} échecs." \
           " (#{EXPECTED_LOTS} lots attendus ; un échec reste isolé)"
      exit(tests_failed > 0 ? 1 : 0)
    end
  end
# === DEV:TESTS END ===
  
  end

begin
  arg_action = ARGV[0].to_s.strip.downcase
  if arg_action == 'dnscrypt-audit'
    data = VPNChecker::Renderers::DNSCryptConfigAudit.run!
    VPNChecker::Renderers::DNSCryptConfigAudit.menu_lines(data).each { |line| puts line }
    exit 0
  elsif arg_action == 'dnscrypt-block-probe'
    data = VPNChecker::Renderers::DNSCryptBlockProbe.run!
    VPNChecker::Renderers::DNSCryptBlockProbe.menu_lines(data).each { |line| puts line }
    exit 0
  elsif arg_action == 'dns-stack-audit'
    data = VPNChecker::Renderers::DNSStackAudit.run!
    VPNChecker::Renderers::DNSStackAudit.menu_lines(data).each { |line| puts line }
    exit 0
  elsif arg_action == 'dns-diag'
    data = VPNChecker::Renderers::DNSDiag.run!
    VPNChecker::Renderers::DNSDiag.menu_lines(data).each { |line| puts line }
    exit 0
  elsif arg_action == 'dns-probe'
    data = VPNChecker::Renderers::ManualDNSProbe.run!
    VPNChecker::Renderers::ManualDNSProbe.menu_lines(data).each { |line| puts line }
    exit 0
  elsif arg_action == 'why-check'
    VPNChecker::Infrastructure::VPNBypassSource.run_why_check(ARGV[1]).each { |line| puts line }
    exit 0
  elsif arg_action == 'purge'
    VPNChecker::Infrastructure::SecureDiskCache.purge_all!
    puts "Cache purgé !"
    exit 0
  elsif ARGV.include?('--version')
    puts "VPN Checker v#{VPNChecker::APP_VERSION}"
    exit 0
  elsif ARGV.include?('--commands')
    actual = File.basename(__FILE__)
    VPNChecker.control_commands(actual).each { |line| puts line }
    unless actual == VPNChecker.expected_file_name
      puts "⚠️ Nom de fichier attendu pour v#{VPNChecker::APP_VERSION} : #{VPNChecker.expected_file_name} (actuel : #{actual})"
    end
    exit 0
  elsif VPNChecker::RUN_TESTS
    VPNChecker::TestRunner.run!
  else
    VPNChecker::Application.new.render
  end

# Rescue global de rendu
rescue StandardError => e
  VPNChecker::Logger.error("Crash application: #{e.class} - #{e.message}\n#{e.backtrace.first(3).join("\n")}")
  puts "⚠️ 🌐 | color=red"
  puts "---"
  puts "VPN Checker Erreur | font=Menlo"
  puts "---"
  puts "Message: #{VPNChecker::Renderers::XbarRenderer.send(:sanitize_xbar, e.message)}"
end
