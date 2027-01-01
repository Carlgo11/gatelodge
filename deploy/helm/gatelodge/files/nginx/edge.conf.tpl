{{- $proxied := eq .Values.edge.visitorAddress.from "proxy-protocol" -}}
{{- $listen := printf "listen 8443 ssl%s" (ternary " proxy_protocol" "" $proxied) -}}
# Query strings carry codes and challenges, so they are never logged.
log_format redacted '$host $request_method $uri $status';
{{- if ne .Values.edge.visitorAddress.from "connection" }}
# Only these may say where a visitor comes from.
{{- range .Values.edge.visitorAddress.trustedCidrs }}
set_real_ip_from {{ . }};
{{- end }}
real_ip_header {{ ternary "proxy_protocol" "X-Forwarded-For" $proxied }};
real_ip_recursive on;
{{- end }}
{{- $hydra := include "sso.host" (list . "hydra") }}
# The same address twice, so that a connection that fails is tried once more. A node can send new ones
# to the address of a replaced pod for two minutes. nginx does not repeat a POST that it has sent.
# Connections are used again, because each new one could be such a one. They are let go before the
# other end closes them after 75 seconds, perhaps just when a POST arrives.
upstream login { server {{ include "sso.host" (list . "iam") }}:8446 max_fails=0; server {{ include "sso.host" (list . "iam") }}:8446 max_fails=0; keepalive 32; keepalive_timeout 30s; }
upstream issuer { server {{ $hydra }}:8444 max_fails=0; server {{ $hydra }}:8444 max_fails=0; keepalive 32; keepalive_timeout 30s; }
proxy_next_upstream error;
server {
  {{ $listen }} default_server;
  ssl_reject_handshake on;
  # A Host header that differs from the TLS name also lands here.
  access_log off;
  error_log /dev/stderr emerg;
  return 421;
}
server {
  {{ $listen }};
  server_name {{ .Values.hosts.issuer }};
  access_log /dev/stdout redacted;
  error_log /dev/stderr emerg;
  ssl_certificate /etc/tls/server.pem;
  ssl_certificate_key /etc/tls/server.key;
  ssl_protocols TLSv1.2 TLSv1.3;
  client_max_body_size 64k;
  # A sign-in's answers carry all that the application sent in their headers, and some send a lot.
  proxy_buffer_size 8k;
  proxy_ssl_certificate /etc/tls/client.pem;
  proxy_ssl_certificate_key /etc/tls/client.key;
  proxy_ssl_trusted_certificate /etc/tls/service-ca.pem;
  proxy_ssl_verify on;
  proxy_ssl_name hydra-admin.internal;
  proxy_ssl_protocols TLSv1.3;
  proxy_set_header Host $host;
  proxy_set_header X-Forwarded-Host $host;
  proxy_set_header X-Forwarded-Proto https;
  proxy_set_header X-Forwarded-For $remote_addr;
  # Hydra gets the path that was matched, however the visitor wrote it.
  location = /oauth2/auth { proxy_pass https://issuer/oauth2/auth; }
  location = /oauth2/token { proxy_pass https://issuer/oauth2/token; }
  location = /.well-known/jwks.json { proxy_pass https://issuer/.well-known/jwks.json; }
  {{- .Files.Get "files/nginx/discovery.conf" | nindent 2 }}
  location / { return 404; }
}
server {
  {{ $listen }};
  server_name {{ .Values.hosts.login }} {{ .Values.hosts.admin }};
  access_log /dev/stdout redacted;
  error_log /dev/stderr emerg;
  ssl_certificate /etc/tls/server.pem;
  ssl_certificate_key /etc/tls/server.key;
  ssl_protocols TLSv1.2 TLSv1.3;
  client_max_body_size 64k;
  # A sign-in's answers carry all that the application sent in their headers, and some send a lot.
  proxy_buffer_size 8k;
  proxy_ssl_certificate /etc/tls/client.pem;
  proxy_ssl_certificate_key /etc/tls/client.key;
  proxy_ssl_trusted_certificate /etc/tls/service-ca.pem;
  proxy_ssl_verify on;
  proxy_ssl_name iam.internal;
  proxy_ssl_server_name on;
  proxy_ssl_protocols TLSv1.3;
  location = /health { return 404; }
  location / {
    proxy_pass https://login;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Host "";
    proxy_set_header X-Forwarded-For $remote_addr;
  }
}
