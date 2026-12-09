//! Usage and help text of main.c (macOS build: pppd, OpenSSL 3), generated from the C macros.

pub const SUMMARY: &str = r#"Client for PPP+TLS VPN tunnel services.
openfortivpn connects to a VPN by setting up a tunnel to the gateway at
<host>:<port>. It spawns a pppd process and operates the communication between
the gateway and this process.

"#;

pub const P1: &str = r#"Options:
  -h --help                     Show this help message and exit.
  --version                     Show version and exit.
  -c <file>, --config=<file>    Specify a custom configuration file (default:
                                /usr/local/etc/openfortivpn/config).
  -u <user>, --username=<user>  VPN account username.
  -p <pass>, --password=<pass>  VPN account password.
  --cookie=<cookie>             A valid session cookie (SVPNCOOKIE).
  --cookie-on-stdin             Read the cookie (SVPNCOOKIE) from standard input.
  --saml-login[=port]           Run a http server to handle SAML login requests
  -o <otp>, --otp=<otp>         One-Time-Password.
  --otp-prompt=<prompt>         Search for the OTP prompt starting with this string.
  --otp-delay=<delay>           Wait <delay> seconds before sending the OTP.
  --no-ftm-push                 Do not use FTM push if the server provides the option.
  --pinentry=<program>          Use the program to supply a secret instead of asking for it.
  --realm=<realm>               Use specified authentication realm.
  --ifname=<interface>          Bind to interface.
  --set-routes=[01]             Set if openfortivpn should configure routes
                                when tunnel is up.
  --sni=<sni>                   Specify a different server name (SNI) than the host argument
                                during TLS handshake.
  --no-routes                   Do not configure routes, same as --set-routes=0.
  --half-internet-routes=[01]   Add two 0.0.0.0/1 and 128.0.0.0/1 routes with higher
                                priority instead of replacing the default route.
  --set-dns=[01]                Set if openfortivpn should add DNS name servers
                                and domain search list in /etc/resolv.conf.
                                If installed resolvconf is used for the update.
  --no-dns                      Do not reconfigure DNS, same as --set-dns=0.
  --ca-file=<file>              Use specified PEM-encoded certificate bundle
                                instead of system-wide store to verify the gateway
                                certificate.
  --user-cert=<file>            Use specified PEM-encoded certificate if the server
                                requires authentication with a certificate.
  --user-cert=pkcs11:           Use smartcard. Takes also partial or full PKCS11-URI.
  --user-key=<file>             Use specified PEM-encoded key if the server requires
                                authentication with a certificate.
  --pem-passphrase=<pass>       Pass phrase for the PEM-encoded key.
  --use-syslog                  Log to syslog instead of terminal.
  --trusted-cert=<digest>       Trust a given gateway. If classical TLS
                                certificate validation fails, the gateway
                                certificate will be matched against this value.
                                <digest> is the X509 certificate's sha256 sum.
                                This option can be used multiple times to trust
                                several certificates.
"#;

pub const P2: &str = r#"  --insecure-ssl                Do not disable insecure TLS protocols/ciphers.
                                Also enable TLS v1.0 if applicable.
                                If your server requires a specific cipher or protocol,
                                consider using --cipher-list and/or --min-tls instead.
  --cipher-list=<ciphers>       OpenSSL ciphers to use. If default does not work
                                you can try with the cipher suggested in the output
                                of 'openssl s_client -connect <host:port>'
                                (e.g. AES256-GCM-SHA384). Applies to TLS v1.2 or
                                lower only, not to be used with TLS v1.3 ciphers.
  --min-tls                     Use minimum TLS version instead of system default.
                                Valid values are 1.0, 1.1, 1.2, 1.3.
  --seclevel-1                  If --cipher-list is not specified, add @SECLEVEL=1 to
                                (compiled in) list of ciphers. This lowers limits on
                                dh key. Applies to TLS v1.2 or lower only.
  --persistent=<interval>       Run the vpn persistently in a loop and try to re-
                                connect every <interval> seconds when dropping out.
  -v                            Increase verbosity. Can be used multiple times
                                to be even more verbose.
  -q                            Decrease verbosity. Can be used multiple times
                                to be even less verbose.
"#;

pub const PPPD_HELP: &str = r#"  --pppd-use-peerdns=[01]       Whether to ask peer ppp server for DNS server
                                addresses and make pppd rewrite /etc/resolv.conf.
  --pppd-no-peerdns             Same as --pppd-use-peerdns=0. pppd will not
                                modify DNS resolution then.
  --pppd-log=<file>             Set pppd in debug mode and save its logs into
                                <file>.
  --pppd-plugin=<file>          Use specified pppd plugin instead of configuring
                                resolver and routes directly.
  --pppd-ifname=<string>        Set the pppd interface name, if supported by pppd.
  --pppd-ipparam=<string>       Provides an extra parameter to the ip-up, ip-pre-up
                                and ip-down scripts. See man (8) pppd.
  --pppd-call=<name>            Move most pppd options from pppd cmdline to
                                /etc/ppp/peers/<name> and invoke pppd with
                                'call <name>'.
  --pppd-accept-remote=[01]     Whether to invoke pppd with 'ipcp-accept-remote'.
                                Disable for pppd < 2.5.0.
"#;

pub const CONFIG: &str = r#"
Configuration file:
  Options can be taken from a configuration file. Options passed in the
  command line will override those from the configuration file, though. The
  default configuration file is /usr/local/etc/openfortivpn/config,
  but this can be set using the -c option.
  A simple configuration file example looks like:
      # this is a comment
      host = vpn-gateway
      port = 8443
      username = foo
      password = bar
      trusted-cert = certificatedigest4daa8c5fe6c...
      trusted-cert = othercertificatedigest6631bf...
  For a full-featured configuration see man openfortivpn(1).
"#;

pub const RESOLVCONF_HELP: &str = r#"  --use-resolvconf=[01]         If possible use resolvconf to update /etc/resolv.conf.
"#;

pub const USAGE_A: &str = r#"Usage: openfortivpn [<host>[:<port>]] [-u <user>] [-p <pass>]
                    [--cookie=<cookie>] [--cookie-on-stdin] [--saml-login]
                    [--otp=<otp>] [--otp-delay=<delay>] [--otp-prompt=<prompt>]
                    [--pinentry=<program>] [--realm=<realm>]
                    [--ifname=<ifname>] [--set-routes=<0|1>]
                    [--half-internet-routes=<0|1>] [--set-dns=<0|1>]
                    [--pppd-use-peerdns=<0|1>] [--pppd-log=<file>]
                    [--pppd-ifname=<string>] [--pppd-ipparam=<string>]
                    [--pppd-call=<name>] [--pppd-plugin=<file>]
                    [--pppd-accept-remote=<0|1>]
                    "#;

pub const USAGE_B: &str = r#"[--ca-file=<file>]
                    [--user-cert=<file>] [--user-key=<file>]
                    [--use-syslog] [--trusted-cert=<digest>]
                    [--persistent=<interval>] [-c <file>] [-v|-q]
       openfortivpn --help
       openfortivpn --version

"#;
