#!/usr/bin/env bash
# Bootstrap the operator in a private terminal; the worker never runs this script.
set +x
set -euo pipefail
umask 077

ssh_option=()
if [[ ${1-} == --trusted-ssh ]]; then
    ssh_option=(--trusted-ssh)
    shift
fi
if [[ $# != 6 ]]; then
    printf '%s\n' 'Usage: bash scripts/enroll-aks.sh [--trusted-ssh] SUBSCRIPTION RESOURCE_GROUP CLUSTER VAULT APP_CLIENT_ID GITHUB_LOGIN' >&2
    exit 2
fi
if [[ ! -t 0 || ! -t 1 || ! -t 2 || -v CI || -v GITHUB_ACTIONS || -v GITLAB_CI || -v TF_BUILD || -v JENKINS_URL || -v BUILDKITE || -v CODESPACES || -v KUBERNETES_SERVICE_HOST || -v SSLKEYLOGFILE || -v SSL_CERT_FILE || -v SSL_CERT_DIR ]]; then
    printf '%s\n' 'Use a private Linux TTY without CI, TLS overrides, pipes or redirections.' >&2
    exit 2
fi
if [[ ( -v SSH_CONNECTION || -v SSH_TTY || -v SSH_CLIENT ) && ${#ssh_option[@]} -eq 0 ]]; then
    printf '%s\n' 'For a trusted SSH host and an unrecorded terminal, explicitly pass --trusted-ssh.' >&2
    exit 2
fi
if ! python3 -I -c 'import os,sys; sys.exit(not (sys.platform.startswith("linux") and os.tcgetpgrp(0) == os.getpgrp()))'; then
    printf '%s\n' 'Enrollment requires a foreground Linux terminal.' >&2
    exit 2
fi
sub=$1 group=$2 cluster=$3 vault=$4 app=$5 reviewer=$6
for arg in "$sub" "$group" "$cluster" "$vault" "$app" "$reviewer"; do
    [[ $arg =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || { echo 'Invalid public identifier.' >&2; exit 2; }
done
script_dir=$(cd -- "$(dirname -- "$0")" && pwd -P)
export AZURE_CORE_COLLECT_TELEMETRY=no AZURE_LOGGING_ENABLE_LOG_FILE=false AZURE_CORE_ONLY_SHOW_ERRORS=true
test "$(az cloud show --query name -o tsv)" = AzureCloud
test "$(az account show --subscription "$sub" --query user.type -o tsv)" = user
sub_id=$(az account show --subscription "$sub" --query id -o tsv)
vault_id=$(az keyvault show --subscription "$sub" -g "$group" -n "$vault" --query id -o tsv)
test "${vault_id,,}" = "/subscriptions/${sub_id,,}/resourcegroups/${group,,}/providers/microsoft.keyvault/vaults/${vault,,}"
test "$(az keyvault show --subscription "$sub" -g "$group" -n "$vault" --query properties.enableRbacAuthorization -o tsv)" = true
# Identify the current ARM caller locally; the token never enters shell variables or argv.
oid=$(az account get-access-token --subscription "$sub" --resource https://management.azure.com/ --query accessToken -o tsv |
    python3 -I -c 'import base64,json,sys,uuid; p=sys.stdin.buffer.read().strip().split(b".")[1]; print(uuid.UUID(json.loads(base64.urlsafe_b64decode(p+b"="*(-len(p)%4)))["oid"]))')
scope="$vault_id/secrets/reviewer-rotation"
role="/subscriptions/$sub_id/providers/Microsoft.Authorization/roleDefinitions/b86a8fe4-44ce-4948-aee5-eccb2c155cd7"
id=$(python3 -I -c 'import uuid; print(uuid.uuid4())')
entity="$scope/providers/Microsoft.Authorization/roleAssignments/$id"
url="https://management.azure.com$entity?api-version=2022-04-01"
list="https://management.azure.com$scope/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01&\$filter=atScope()"
temp=$(mktemp -d)
export KUBECONFIG="$temp/config"
attempted=false

cleanup() {
    code=$?
    trap - EXIT INT TERM HUP
    set +e
    if [[ $attempted == true ]]; then
        removed=false
        for delay in 1 2 4 8; do
            az rest --subscription "$sub" --method delete --url "$url" --output none 2>/dev/null
            if az rest --subscription "$sub" --method get --url "$list" -o json |
                jq -e --arg id "$entity" '.nextLink==null and all(.value[]; (.id|ascii_downcase)!=($id|ascii_downcase))' >/dev/null; then
                removed=true
                break
            fi
            sleep "$delay"
        done
        if [[ $removed == true ]]; then
            echo 'Verified removal of the temporary reviewer-rotation role.'
        else
            printf 'Could not verify revocation. Reconcile this exact assignment: %s\n' "$entity" >&2
            code=1
        fi
    fi
    rm -f -- "$KUBECONFIG"
    rmdir -- "$temp"
    exit "$code"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

az aks get-credentials --subscription "$sub" -g "$group" -n "$cluster" --format exec -f "$KUBECONFIG" --output none
kubelogin convert-kubeconfig -l azurecli --kubeconfig "$KUBECONFIG"
context=$(kubectl config current-context)
test "$(kubectl --context "$context" -n dependabot-queue get cronjob reviewer-rotator -o jsonpath='{.spec.suspend}')" = true
existing=$(az rest --subscription "$sub" --method get --url "$list" -o json |
    jq -er --arg p "$oid" --arg s "$scope" --arg r "$role" '
      if .nextLink then error("incomplete role listing") else
      [.value[]|select(.properties.principalId==$p and (.properties.scope|ascii_downcase)==($s|ascii_downcase)
      and (.properties.roleDefinitionId|ascii_downcase)==($r|ascii_downcase))]|length end')
if [[ $existing == 0 ]]; then
    printf 'Temporary Secrets Officer on %s only (includes read/delete). No access to worker-app-key.\n' "$scope"
    printf 'Type grant within 15 minutes to permit this one-time assignment: '
    read -r -t 900 answer || { echo 'Enrollment cancelled or timed out.' >&2; exit 1; }
    [[ $answer == grant ]] || { echo 'Cancelled.'; exit 1; }
    printf 'Temporary assignment for recovery if interrupted: %s\n' "$entity"
    body=$(jq -nc --arg p "$oid" --arg r "$role" '{properties:{principalId:$p,principalType:"User",roleDefinitionId:$r,description:"One-time reviewer enrollment; revoke on exit."}}')
    attempted=true
    az rest --subscription "$sub" --method put --url "$url" --body "$body" --output none
    # A new empty secret has no versions. Delay only for RBAC propagation,
    # never conflate a denied/unknown read with an absent credential.
    deadline=$((SECONDS+360))
    while ! msg=$(az keyvault secret list-versions --subscription "$sub" --vault-name "$vault" --name reviewer-rotation --query 'length(@)' -o tsv 2>&1); do
        [[ $msg != *'Code: SecretNotFound'* ]] || break
        [[ $msg == *ForbiddenByRbac* && SECONDS -lt deadline ]] || { echo 'Cannot read version metadata; enrollment stopped.' >&2; exit 1; }
        sleep 8
    done
fi
python3 -I "$script_dir/enroll.py" "${ssh_option[@]}" --subscription "$sub_id" --client-id "$app" --reviewer-login "$reviewer" \
    --vault "$vault" --context "$context" --namespace dependabot-queue
