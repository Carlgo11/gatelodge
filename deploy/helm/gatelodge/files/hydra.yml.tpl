# The database address and the keys come from the environment.
serve:
  public:
    port: 4444
    host: 127.0.0.1
  admin:
    port: 4445
    host: 127.0.0.1
  cookies:
    same_site_mode: Lax
  tls:
    allow_termination_from: [127.0.0.1/32]
urls:
  self:
    issuer: https://{{ .Values.hosts.issuer }}
  login: https://{{ .Values.hosts.login }}/login
  consent: https://{{ .Values.hosts.login }}/consent
  logout: https://{{ .Values.hosts.login }}/logout
  error: https://{{ .Values.hosts.login }}/error
oidc:
  dynamic_client_registration:
    enabled: false
oauth2:
  pkce:
    enforced: true
strategies:
  access_token: opaque
ttl:
  # The worker relies on this. See docs/OIDC.md before changing it.
  login_consent_request: 10m
  # Applications keep their own sessions, so tokens only need to survive the exchange.
  auth_code: 1m
  access_token: 5m
  id_token: 5m
sqa:
  opt_out: true
