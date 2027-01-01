# Your own policies

Groups and grants say who may do what. [Policies](../AUTHORIZATION.md#policies) can ask for more, such as a recent sign-in, or refuse. They never give anything. Without this page you use those of this project. Your own files replace all of them, so start from a copy.

A policy may name only applications and resources that are in the settings. If it is to limit a new application, give people access only after it is deployed. Have somebody review each change, for example in Git, and test the denied cases too.

The [portal](portal.md) shows what the installed policies need, on the page of each application and wherever you give access. *Applications*, *Policies* has all of them. If a condition is in words and nothing supplies its signal, it says that this can never be true. For conditions shown as written it does not say so, so check those yourself.

*Versions so far*, at the end of that page, lists the files the login service was started with, when each version first answered, and starts with wrong files. A version that never answered points to a failed deployment. Why it failed is only known to the tool that deploys. An upgrade that was refused before the login service started is not listed.

## Change and pack them

With `ssoctl`, in the folder of [your installation](../operations/ssoctl.md#the-folder):

```sh
ssoctl init ../installation --with-policies
# Edit ../installation/policies/ and the tests in ../installation/policies/tests/
ssoctl policy pack ../installation --name office_1 --chart deploy/helm/gatelodge
ssoctl policy test ../installation --chart deploy/helm/gatelodge
```

Packing writes a version into every file. It is the name you give and a digest of the content, so the same files always get the same version. Names like `r1` belong to this project. Pack again after every change. The result is `generated/policies.yaml`. **From then on, give it to every upgrade.** One without it is refused, because it would drop your conditions.

**Nothing stops an upgrade when your own tests fail.** Run `policy test` each time, and let your pipeline stop if it does not end with 0. It also finds what packing does not, such as shared variables that do not exist. It needs Docker.

## Check a change before you pack it

The policy workspace is a program of its own, for a terminal and for CI, and [with a page](#with-a-page). It runs Cerbos itself, needs no network, and knows nothing of your installation but the two files you give it. No image of it is published yet, so build it. In the folder of this repository:

```sh
docker build -t gatelodge-workbench -f apps/workbench/Dockerfile .
bun apps/iam/src/policy-tool.ts catalog applications.json Europe/Stockholm > catalog.json
workbench() { docker run --rm --network none --read-only --tmpfs /tmp --user "$(id -u)" -v "$PWD:/work:${access:-ro}" gatelodge-workbench "$@"; }
workbench check my-policies catalog.json
workbench compare old-policies my-policies catalog.json
```

- The catalog lists applications, resources and signals. It holds no person, group or grant.
- `check` makes up cases from the rules, on both sides of each limit, and lets Cerbos decide them and your own. It ends with 1 if anything is wrong, such as a condition that lets people in when a signal is missing.
- `compare` lists the cases that two versions decide differently. Other requests may differ too.
- `access=rw workbench cases my-policies catalog.json` writes the made-up cases to `generated_test.yaml`, so that `policy test` runs them as well. Pack the folder afterwards. Nothing else needs to write.
- `try FOLDER CATALOG QUESTION` decides one question from a JSON file, in the form that the login service asks it.

Rules and expressions that it cannot put into words are left as they are, and both `check` and `compare` name them in a warning. For those it only tries a few requests with and without each signal they mention, to find one that is let in because a signal is missing. That can miss something, so read them yourself. A comment goes with the condition it belongs to if that is removed. If a change would lose another one, it is refused.

### With a page

The same image serves a page where people write rules without knowing the format, try requests, keep test cases, compare and export. **Nothing in it changes the policies in use.** It has no way to them, and what it exports is a file to review and deploy like any other. It is optional, and the chart does not install it.

1. Register it like any [application](applications.md), for example as `policies`, with the callback `https://policies.example.com/auth/callback`. Whoever gets access to it may write drafts, and learns the names of applications, resources and signals in the catalog.
2. Write its settings. All files have to be readable for user 65532.

   ```json
   {
     "origin": "https://policies.example.com",
     "issuer": "https://issuer.example.com",
     "clientId": "policies",
     "clientSecretFile": "/run/workspace/client-secret",
     "catalogFile": "/run/workspace/catalog.json"
   }
   ```

3. Start it behind a proxy with TLS that lets requests of 2 MB through. It listens on port 3000 and needs to reach the issuer, and nothing else.

   ```sh
   docker run -d --name policy-workspace --init --restart unless-stopped --read-only --tmpfs /tmp --cap-drop ALL --memory 1g -v "$PWD/workspace:/run/workspace:ro" -p 127.0.0.1:3000:3000 gatelodge-workbench serve /run/workspace/config.json
   ```

- A draft is only in the open page. The server keeps none and logs none, and the page warns before it is left with changes that were not exported.
- Each piece of work is a process of its own, and is stopped after 30 seconds. At most two checks run at once, so with many people at work some are asked to try again.
- A sign-in lasts an hour, because the workspace cannot ask whether the access still holds. The draft stays in the page while you sign in again. **Someone whose access you take away can go on until then**, with drafts only.
- Write a new catalog and restart it after you change applications, resources or signals.

## Without `ssoctl`

```sh
cp -r policies my-policies
```

1. **Pack them** after every change. The first line reads the applications from the cluster, so install a new one first.

   ```sh
   kubectl -n gatelodge get configmap gatelodge-config -o jsonpath='{.data.applications\.json}' > applications.json
   image=registry.example.com/gatelodge@sha256:...
   revision=$(docker run --rm --network none --user "$(id -u)" -v "$PWD/my-policies:/policies" -v "$PWD/applications.json:/applications.json:ro" "$image" apps/iam/src/policy-tool.ts pack /policies office_1 /applications.json)
   echo "$revision"
   ```

2. **Run their tests** with the Cerbos of the chart:

   ```sh
   cerbos=$(sed -n 's/^  cerbos: docker/docker/p' deploy/helm/gatelodge/values.yaml)
   docker run --rm --network none --user "$(id -u)" -v "$PWD/my-policies:/policies:ro" "$cerbos" compile /policies
   ```

3. **Write them as settings**, without the tests, in the same shell:

   ```sh
   {
     echo "policies:"
     echo "  version: $revision"
     echo "  files:"
     for file in my-policies/*.yaml; do
       case $file in *_test.yaml) continue ;; esac
       echo "    ${file##*/}: |+"
       sed 's/^/      /' "$file"
     done
   } > policies.yaml
   ```

   Give this file to Helm with one more `-f`, like `generated/policies.yaml` below.

## Deploy them

1. **Upgrade.** Both services restart. Until both have the new policies, nobody gets access to anything.

   ```sh
   helm upgrade gatelodge deploy/helm/gatelodge -n gatelodge -f ../installation/installation.yaml -f ../installation/applications/wiki.yaml -f ../installation/generated/policies.yaml --wait
   ```

   A job first checks that the files are what the version says and that Cerbos can read them. If not, the upgrade fails and everything goes on as before. [Its log says why](../deployment/upgrade.md#what-the-check-refuses).

   The job also asks the new policies whether an owner could open the portal. If not, or if they do not answer, there is a `WARNING` in the output of Helm, and the upgrade goes on. It has to, because it could be the way out of a lockout. Afterwards the job is gone. Tools that apply the chart for you, such as Argo CD and Flux, may not show the line.

2. **Compare the versions.** Cerbos started with the first one, and the login service expects the second. They must be the same.

   ```sh
   kubectl -n gatelodge logs deployment/gatelodge-cerbos -c check
   kubectl -n gatelodge logs deployment/gatelodge-iam -c iam | grep '"started":true'
   ```

3. **Ask the questions that matter** with `ssoctl policy ask`, or with the command below: may an owner open the portal, may someone with a grant open an application, and is someone without one refused. Nobody is signed in for this. If you may not run commands there, look for `policyAnswers` in the log of the login service, which asks the same at every start.

   ```sh
   kubectl -n gatelodge exec deployment/gatelodge-iam -c iam -- bun apps/iam/src/policy-tool.ts ask
   ```

## Go back, or drop them

**To go back**, pack the earlier files, or take the earlier `generated/policies.yaml` out of Git, and upgrade. The version is then the earlier one again, in the audit log too. Do not use `helm rollback` for this. It also brings back earlier programs, and it skips the check.

**To drop your own policies** for those of this project, leave them out and add `--set policies.dropOwn=true` once. The same goes for the recovery policies.

## When policies lock everyone out

With wrong policy files people can still sign in, but nothing opens for them. The same is true when the two services expect different policies.

The way out needs the access you deploy with, but neither the portal nor a sign-in. The database has to be up, because every upgrade runs the migrations.

1. **Find the cause.** The first command shows why an upgrade was refused, the second why Cerbos does not start. If both are fine, the files are valid but refuse too much.

   ```sh
   kubectl -n gatelodge logs -l app.kubernetes.io/component=policy-check --all-containers --ignore-errors --tail=-1
   kubectl -n gatelodge logs -l app.kubernetes.io/component=cerbos -c check --prefix --ignore-errors --tail=-1
   ```

2. **Deploy policies that work.** Best are the last ones that did, because they keep every condition: give Helm their file and upgrade as above. If you do not have them, use the recovery policies that come with the chart. Owners can then open the portal, and nothing else opens for anybody. They replace your own files, which you can leave out or keep giving.

   ```sh
   helm upgrade gatelodge deploy/helm/gatelodge -n gatelodge -f ../installation/installation.yaml -f ../installation/applications/wiki.yaml --set policies.recovery=true --wait
   ```

   If something applies the chart by itself, such as Argo CD or Flux, set `policies.recovery: true` in the values instead. Do not go back to the policies of this project to get in quickly. They drop your conditions, so more people get in than before.

3. **Compare the versions and ask the questions** as in steps 2 and 3 [above](#deploy-them). The recovery version starts with `recovery_`. With it, an owner can open the portal, and someone with a grant is rightly refused.
4. **Repair your files**, pack them and upgrade without `policies.recovery`.

## On a plain server

For Docker Compose, as in [`deploy/dev`](../../deploy/dev/compose.yml). Pack the files [without `ssoctl`](#without-ssoctl), or with `bun apps/iam/src/policy-tool.ts pack FOLDER office_1 applications.json`. Keep each packed folder, so that you can go back to it. Nothing here needs the portal or a sign-in.

1. Print the version of the folder. Write it as `policyVersion` into `iam.json`.

   ```sh
   bun apps/iam/src/policy-tool.ts show /srv/policies/office_2 applications.json
   ```

2. Check and copy the files. If this refuses, it says why, and everything runs on as before. Then put the old version back.

   ```sh
   export SSO_POLICIES=/srv/policies/office_2   # keep it, in .env for example
   docker compose run --rm policies
   ```

3. Restart Cerbos and the login service, each with its proxy, and then the edge. For some seconds nobody can sign in or get access.

   ```sh
   docker compose up -d --force-recreate --no-deps --wait cerbos pdp-proxy iam iam-proxy
   docker compose restart edge
   ```

4. Ask whether an owner may open the portal, and whether someone without a grant is refused.

   ```sh
   docker compose exec iam bun /repo/apps/iam/src/policy-tool.ts ask
   ```

`docker compose restart` alone does not run the checker. Cerbos then starts with the copy from before. If the whole stack starts with files that are refused, `docker compose up` stops before the edge. People can still sign in, but not open anything, after `docker compose up -d --no-deps iam iam-proxy` and then the same for `edge`. Without Compose, make `copy` a part of starting Cerbos, run by another user than Cerbos.

**If the policies lock everyone out,** do the same with the last folder that worked. It keeps every condition. If you have none, use `recovery-policies/`, with the effect described [above](#when-policies-lock-everyone-out).
