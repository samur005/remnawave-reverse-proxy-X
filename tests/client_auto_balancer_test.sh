#!/bin/bash
set -eo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODULE="${CB_TEST_MODULE:-$ROOT/src/modules/client_balancer.sh}"
source "$MODULE"
declare -A LANG
err_msg() { :; }
step_ok() { :; }
reading_yn() { return 0; }
TEMP="$(mktemp -d)"
trap 'rm -rf "$TEMP"' EXIT
cb_api() {
    local method="$1" path="$2" payload="${3:-}"
    case "$method:$path" in
        GET:/api/subscription-templates\?*)
            printf '%s' '{"response":{"templates":[{"uuid":"test","name":"Default","templateType":"XRAY_JSON"}]}}';;
        GET:/api/subscription-templates/test) cat "$TEMP/template";;
        PATCH:/api/subscription-templates)
            printf '%s' "$payload" > "$TEMP/patch"
            jq -nc --argjson p "$payload" '{response: ($p + {supportsClientAutoBalancer:true})}' > "$TEMP/template"
            cat "$TEMP/template";;
        *) echo "Unexpected API call: $method:$path" >&2; return 1;;
    esac
}
echo '{"response":{"uuid":"test","supportsClientAutoBalancer":true,"templateJson":{"dns":{"servers":["test"]}}}}' > "$TEMP/template"
cb_auto_balancer_toggle
jq -e '.templateJson.remnawave.autoBalancer == true and .templateJson.dns.servers == ["test"]' "$TEMP/patch" >/dev/null
cb_auto_balancer_toggle
jq -e '(.templateJson | has("remnawave") | not) and .templateJson.dns.servers == ["test"]' "$TEMP/patch" >/dev/null
rm "$TEMP/patch"
echo '{"response":{"uuid":"test","templateJson":{}}}' > "$TEMP/template"
if cb_auto_balancer_toggle; then echo 'old backend was not refused' >&2; exit 1; fi
test ! -e "$TEMP/patch"
echo '{"response":{"uuid":"test","supportsClientAutoBalancer":true,"templateJson":{"remnawave":{"addVirtualHostAsOutbound":true}}}}' > "$TEMP/template"
if cb_auto_balancer_toggle; then echo 'advanced injector was not refused' >&2; exit 1; fi
test ! -e "$TEMP/patch"
echo '4 mocked API tests passed: enable, disable, old backend, advanced injector'
