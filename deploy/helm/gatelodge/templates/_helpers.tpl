{{/* Those that need a component take a list: the root and the component's name. */}}
{{- define "sso.name" -}}{{ (index . 0).Release.Name }}-{{ index . 1 }}{{- end }}
{{- define "sso.host" -}}{{ include "sso.name" . }}.{{ (index . 0).Release.Namespace }}.svc{{- end }}

{{- define "sso.selector" -}}
app.kubernetes.io/name: gatelodge
app.kubernetes.io/instance: {{ (index . 0).Release.Name }}
app.kubernetes.io/component: {{ index . 1 }}
{{- end }}
{{- define "sso.labels" -}}
{{ include "sso.selector" . }}
app.kubernetes.io/managed-by: {{ (index . 0).Release.Service }}
helm.sh/chart: gatelodge-{{ (index . 0).Chart.Version | replace "+" "_" }}
{{- end }}
{{- define "sso.metadata" -}}
name: {{ include "sso.name" . }}
labels:
  {{- include "sso.labels" . | nindent 2 }}
{{- end }}

{{- define "sso.image" -}}{{ .Values.image.repository }}@{{ .Values.image.digest }}{{- end }}

{{- define "sso.pod" -}}
automountServiceAccountToken: false
enableServiceLinks: false
{{- with .Values.imagePullSecrets }}
imagePullSecrets: {{ toJson . }}
{{- end }}
securityContext:
  runAsNonRoot: true
  runAsUser: 65532
  runAsGroup: 65532
  # Lets the containers read mounted Secrets, which nobody else can.
  fsGroup: 65532
  seccompProfile: { type: RuntimeDefault }
{{- end }}
{{- define "sso.container" -}}
imagePullPolicy: IfNotPresent
securityContext:
  allowPrivilegeEscalation: false
  readOnlyRootFilesystem: true
  capabilities: { drop: [ALL] }
{{- end }}

{{/*
nginx with checked copies of its certificates. Takes the root and what the script needs to know. The
liveness check only asks whether the script still looks for new files. The readiness check never does.
*/}}
{{- define "sso.nginx" -}}
{{- $root := index . 0 -}}
# Without the image's entrypoint, which edits the configuration.
command: [sh, /etc/nginx/certificates.sh, serve]
env:
  {{- range $name, $value := index . 1 }}
  - { name: {{ $name }}, value: {{ $value | quote }} }
  {{- end }}
{{ include "sso.container" $root }}
resources: {{ toJson $root.Values.resources.nginx }}
livenessProbe:
  exec: { command: [sh, /etc/nginx/certificates.sh, alive] }
  periodSeconds: 30
  timeoutSeconds: 5
{{- end }}
{{/* One by one, because these then stay as they were when the pod started. A reload reads them again. */}}
{{- define "sso.nginxConfigMounts" -}}
- { name: {{ . }}, mountPath: /etc/nginx/conf.d/default.conf, subPath: default.conf, readOnly: true }
- { name: {{ . }}, mountPath: /etc/nginx/certificates.sh, subPath: certificates.sh, readOnly: true }
{{- end }}
{{/* The copies hold private keys, so they are in memory only. */}}
{{- define "sso.nginxCopies" -}}
emptyDir: { medium: Memory, sizeLimit: 8Mi }
{{- end }}

{{/* The proxy in front of a service that listens on loopback. Takes the root, a health check there and
the port and names of the certificate that callers check. */}}
{{- define "sso.proxy" -}}
{{- $root := index . 0 -}}
- name: proxy
  image: {{ $root.Values.images.nginx }}
  {{- include "sso.nginx" (list $root (dict "PORT" (index . 2) "SERVICE_HOSTS" (index . 3))) | nindent 2 }}
  readinessProbe:
    exec: { command: [curl, -fsS, -o, /dev/null, {{ index . 1 | quote }}] }
    periodSeconds: 5
    timeoutSeconds: 3
  volumeMounts:
    {{- include "sso.nginxConfigMounts" "proxy-config" | nindent 4 }}
    - { name: proxy-tls, mountPath: /etc/tls-given, readOnly: true }
    - { name: proxy-copies, mountPath: /etc/tls }
    - { name: proxy-cache, mountPath: /var/cache/nginx }
    - { name: proxy-run, mountPath: /run }
{{- end }}
{{/* Takes the root, the file in files/nginx and the certificate. */}}
{{- define "sso.proxyVolumes" -}}
{{- $root := index . 0 -}}
- name: proxy-config
  configMap:
    name: {{ include "sso.name" (list $root "config") }}
    items: [{ key: {{ index . 1 }}, path: default.conf }, { key: certificates.sh, path: certificates.sh }]
- name: proxy-tls
  secret:
    secretName: {{ include "sso.name" (list $root (index . 2)) }}-tls
    defaultMode: 0440
    items:
      - { key: ca.crt, path: ca.pem }
      - { key: tls.crt, path: server.pem }
      - { key: tls.key, path: server.key }
- name: proxy-copies
  {{- include "sso.nginxCopies" . | nindent 2 }}
- { name: proxy-cache, emptyDir: {} }
- { name: proxy-run, emptyDir: {} }
{{- end }}

{{- define "sso.databaseCa" -}}
- name: database-ca
  secret:
    secretName: {{ .Values.database.caSecret }}
    defaultMode: 0440
    items: [{ key: ca.crt, path: ca.crt }]
{{- end }}
{{/* One password. Takes the root and the role. */}}
{{- define "sso.databasePassword" -}}
- name: database-password
  secret:
    secretName: {{ (index . 0).Values.secrets.database }}
    defaultMode: 0440
    items: [{ key: {{ index . 1 }}, path: password }]
{{- end }}

{{/* The connection is always verified. Only the password comes from outside. */}}
{{- define "sso.hydraDatabase" -}}
- name: HYDRA_DB_PASSWORD
  valueFrom: { secretKeyRef: { name: {{ .Values.secrets.database }}, key: hydra } }
- name: DSN
  value: postgres://hydra:$(HYDRA_DB_PASSWORD)@{{ .Values.database.host }}:{{ .Values.database.port }}/hydra?sslmode=verify-full&sslrootcert=/run/database/ca.crt
{{- end }}

{{/* Every policy file, as a map from name to content. */}}
{{- define "sso.policies" -}}
{{- $files := .Values.policies.files -}}
{{- if .Values.policies.recovery -}}
  {{- /* First, so that no mistake in the other settings gets in its way. */ -}}
  {{- $files = dict -}}
  {{- range $path, $content := .Files.Glob "files/recovery-policies/*.yaml" -}}
    {{- $_ := set $files (base $path) (toString $content) -}}
  {{- end -}}
{{- else if $files -}}
  {{- if regexMatch "^([rR][0-9]+|[rR][eE][cC][oO][vV][eE][rR][yY])(_|$)" (toString .Values.policies.version) -}}
    {{- fail "policies.version: names like r1 belong to the policies of this project. Pack your own files with another name, and give the version that prints. See docs/administration/policies.md." -}}
  {{- end -}}
{{- else -}}
  {{- /* An upgrade that forgets them would let more people in. Only Helm itself can look this up. */ -}}
  {{- $installed := lookup "v1" "ConfigMap" .Release.Namespace (include "sso.name" (list . "config")) -}}
  {{- $before := get (get ($installed.data | default dict) "iam.json" | default "{}" | fromJson) "policyVersion" | default "r1" -}}
  {{- if not (or .Values.policies.dropOwn (regexMatch "^r[0-9]+(_|$)" $before)) -}}
    {{- fail (printf "policies: %s is installed, but the values have no policies of your own. Give them again, also after a recovery. To go back to the policies of this project, without your conditions, set policies.dropOwn: true." $before) -}}
  {{- end -}}
  {{- $files = dict -}}
  {{- range $path, $content := .Files.Glob "files/policies/*.yaml" -}}
    {{- if not (contains (printf "version: %s\n" $.Values.policies.version) (toString $content)) -}}
      {{- fail "policies.version: the policies of this project have another version. Leave it out, or give your own files." -}}
    {{- end -}}
    {{- $_ := set $files (base $path) (toString $content) -}}
  {{- end -}}
{{- end -}}
{{- toYaml $files -}}
{{- end }}
{{- define "sso.policyVersion" -}}
{{- if .Values.policies.recovery -}}
  {{- (.Files.Get "files/recovery-policies/application.yaml" | fromYaml).resourcePolicy.version -}}
{{- else -}}
  {{- .Values.policies.version -}}
{{- end -}}
{{- end }}
{{/* Mounted one by one, because a ConfigMap volume holds links and the service refuses those. */}}
{{- define "sso.policyMounts" -}}
{{- $folder := index . 1 -}}
{{- range $name := include "sso.policies" (index . 0) | fromYaml | keys | sortAlpha }}
- { name: policies, mountPath: {{ $folder }}/{{ $name }}, subPath: {{ $name }}, readOnly: true }
{{- end }}
{{- end }}
{{/* Copies the policies if they are what the version says. Cerbos reads only that copy. */}}
{{- define "sso.policyCheck" -}}
- name: check
  image: {{ include "sso.image" . }}
  args:
    - apps/iam/src/policy-tool.ts
    - copy
    - /files
    - /policies
    - {{ include "sso.policyVersion" . | quote }}
    - /catalog/applications.json
  {{- include "sso.container" . | nindent 2 }}
  resources: {{ toJson .Values.resources.check }}
  volumeMounts:
    - { name: catalog, mountPath: /catalog, readOnly: true }
    - { name: checked, mountPath: /policies }
    {{- include "sso.policyMounts" (list . "/files") | nindent 4 }}
{{- end }}
{{/* Takes the ConfigMap with the policies and the one with the catalog. */}}
{{- define "sso.policyCheckVolumes" -}}
- name: policies
  configMap: { name: {{ index . 0 }} }
- name: catalog
  configMap:
    name: {{ index . 1 }}
    items: [{ key: applications.json, path: applications.json }]
- { name: checked, emptyDir: { sizeLimit: 4Mi } }
{{- end }}

{{/* The applications by client ID, as JSON. Helm would quietly drop those in a list that another file follows. */}}
{{- define "sso.applications" -}}
{{- if not (kindIs "map" .Values.applications) -}}
  {{- fail "applications: this is now a map, with the client ID as the name of each entry. A list is no longer read. Write each application like this, best in a file of its own:\n\napplications:\n  wiki:\n    serviceIdentity: wiki\n    name: Wiki\n    callbacks: [https://wiki.example.com/auth/callback]\n\nSee docs/administration/applications.md." -}}
{{- end -}}
{{- toJson .Values.applications -}}
{{- end }}
{{- define "sso.state" -}}{{ .state | default "enabled" }}{{- end }}
{{/* Only what is not usual, so that an application without a state stays exactly as it was installed. */}}
{{- define "sso.writtenState" -}}
{{- $state := include "sso.state" . -}}
{{- if eq $state "enabled" }}{}{{ else }}{{ dict "state" $state | toJson }}{{ end -}}
{{- end }}
{{/* Client IDs of removed applications that may come back, as a list in JSON. */}}
{{- define "sso.confirmReturn" -}}
{{- $ids := list -}}
{{- range $id, $application := include "sso.applications" . | fromJson -}}
  {{- if $application.confirmReturn }}{{ $ids = append $ids $id }}{{ end -}}
{{- end -}}
{{- toJson $ids -}}
{{- end }}
{{/* Not empty while a broken installation or a restored database is being repaired. */}}
{{- define "sso.emergency" -}}{{ if or .Values.policies.recovery .Values.stopped }}true{{ end }}{{- end }}
{{/* The file name of the logo. None in an emergency, because a broken one would stop the login service. */}}
{{- define "sso.logo" -}}
{{- with .Values.branding.logo }}{{ if not (include "sso.emergency" $) }}logo.{{ .type }}{{ end }}{{ end -}}
{{- end }}
{{- define "sso.logoDark" -}}
{{- with .Values.branding.logoDark }}{{ if not (include "sso.emergency" $) }}logo-dark.{{ .type }}{{ end }}{{ end -}}
{{- end }}
{{/* The file name of the picture behind the sign-in pages. Somebody else makes its ConfigMap. */}}
{{- define "sso.background" -}}
{{- with .Values.branding.background }}{{ if not (include "sso.emergency" $) }}background.{{ .type }}{{ end }}{{ end -}}
{{- end }}
{{- define "sso.iam.json" -}}
{{- $branding := omit .Values.branding "logo" "logoDark" "background" "icons" -}}
{{- if .Values.branding.icons -}}
  {{- $_ := set $branding "iconsFolder" "/run/sso/icons" -}}
{{- end -}}
{{- with include "sso.logoDark" . -}}
  {{- $_ := set $branding "logoDarkFile" (printf "/run/sso/branding/%s" .) -}}
{{- end -}}
{{- with include "sso.background" . -}}
  {{- $_ := set $branding "backgroundFile" (printf "/run/sso/background/%s" .) -}}
{{- end -}}
{{- with include "sso.logo" . -}}
  {{- $_ := set $branding "logoFile" (printf "/run/sso/branding/%s" .) -}}
{{- end -}}
{{- $clients := list -}}
{{- range $id, $application := include "sso.applications" . | fromJson -}}
  {{- $client := pick $application "serviceIdentity" "callbacks" "confirmed" "launch" "hidden" "icon" -}}
  {{- if eq (include "sso.state" $application) "removed" -}}
    {{- $client = pick $application "serviceIdentity" -}}
  {{- end -}}
  {{- $clients = append $clients (merge (dict "clientId" $id) $client (include "sso.writtenState" $application | fromJson)) -}}
{{- end -}}
{{- $hydra := include "sso.host" (list . "hydra") -}}
{{- $certificate := dict "certificateFile" "/run/sso/tls/tls.crt" "keyFile" "/run/sso/tls/tls.key" -}}
{{- $config := dict
  "issuer" (printf "https://%s" .Values.hosts.issuer)
  "loginOrigin" (printf "https://%s" .Values.hosts.login)
  "adminOrigin" (printf "https://%s" .Values.hosts.admin)
  "rpId" .Values.hosts.login
  "trustedProxies" (list "127.0.0.1")
  "trustRoots" (list "/run/sso/tls/ca.crt")
  "policyVersion" (include "sso.policyVersion" .)
  "issuerAdmin" (merge (dict "origin" (printf "https://%s:8445" $hydra)) $certificate)
  "policyService" (merge (dict
    "origin" (printf "https://%s:8443" (include "sso.host" (list . "cerbos")))
    "policies" "/run/sso/policies"
    "applications" "/run/sso/config/applications.json") $certificate)
  "database" (dict
    "host" .Values.database.host
    "port" .Values.database.port
    "name" "iam"
    "user" "iam_runtime"
    "passwordFile" "/run/sso/secrets/database-password"
    "tls" (dict "mode" "verify" "caFile" "/run/sso/database/ca.crt"))
  "portal" (dict
    "clientSecretFile" "/run/sso/secrets/portal-secret"
    "issuerOrigin" (printf "https://%s:8444" $hydra))
  "sessions" .Values.sessions
  "timeZone" .Values.timeZone
  "checksPerMinute" .Values.checksPerMinute
  "branding" $branding
  "clients" $clients -}}
{{- if .Values.passwords.enabled -}}
  {{- $_ := set $config "passwords" (dict "keyFile" "/run/sso/secrets/password-key") -}}
{{- end -}}
{{- if .Values.metrics.enabled -}}
  {{- $_ := set $config "metrics" true -}}
{{- end -}}
{{- toPrettyJson $config -}}
{{- end }}
{{- define "sso.applications.json" -}}
{{- $catalog := list (dict "clientId" "admin" "name" "Administration" "policy" .Values.portal "resources" list "actions" dict) -}}
{{- range $id, $application := include "sso.applications" . | fromJson -}}
  {{- $entry := merge (dict "clientId" $id) (include "sso.writtenState" $application | fromJson) -}}
  {{- if ne (include "sso.state" $application) "removed" -}}
    {{- $entry = mergeOverwrite $entry (dict "policy" dict "resources" list "actions" dict) (pick $application "name" "nonce" "challenge" "claims" "policy" "resources" "actions") -}}
  {{- end -}}
  {{- $catalog = append $catalog $entry -}}
{{- end -}}
{{- toPrettyJson $catalog -}}
{{- end }}

{{/*
Waits before a short job starts. Some clusters apply network policies only a moment after a pod
starts, so a job that connects at once is refused every time. Takes the root, a host and a port.
*/}}
{{- define "sso.waitFor" -}}
{{- $root := index . 0 -}}
- name: wait
  image: {{ include "sso.image" $root }}
  args:
    - -e
    - |
      const [hostname, port] = process.argv.slice(1);
      for (let attempt = 0; attempt < 120; attempt++) {
        const open = Bun.connect({ hostname, port: Number(port), socket: { data() {} } });
        const late = Bun.sleep(1000).then(() => false);
        if (await Promise.race([open.then(() => true, () => late), late])) process.exit(0);
      }
      console.error(`Cannot connect to ${hostname}:${port}. Check the address and the network policies.`);
      process.exit(1);
    - {{ index . 1 }}
    - {{ index . 2 | quote }}
  {{- include "sso.container" $root | nindent 2 }}
  resources: {{ toJson $root.Values.resources.jobs }}
{{- end }}

{{/* For the login service and the worker. Without it they never end by themselves. */}}
{{- define "sso.restartMinutes" -}}
{{- with .Values.certificates.renewal }}{{ if .restart -}}
- { name: SSO_CERTIFICATE_RESTART_MINUTES, value: {{ .withinMinutes | quote }} }
{{- end }}{{ end -}}
{{- end }}

{{/* None while a restored database is being prepared. */}}
{{- define "sso.replicas" -}}{{ ternary 0 1 .Values.stopped }}{{- end }}
