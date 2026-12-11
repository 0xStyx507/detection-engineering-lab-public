#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.."
for command in docker python3 jq sha256sum cmp cut mktemp; do
  command -v "$command" >/dev/null || { echo "Missing dependency: $command" >&2; exit 1; }
done
project="detection-floci-$(python3 -c 'import secrets; print(secrets.token_hex(8))')"
work="$(mktemp -d)"
compose() {
  docker compose --env-file /dev/null --project-name "$project" -f labs/floci-artifact/compose.yml "$@"
}
cleanup() {
  local code=$?
  trap - EXIT
  compose down --volumes --timeout 10 || code=1
  rm -rf -- "$work"
  exit "$code"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Verify the isolation contract before starting any containers.
compose config --format json | jq -e '
  .networks.default.internal == true
  and (.services | keys == ["floci"])
  and ([.services[] | ((.ports // []) | length == 0)
    and (.privileged != true)
    and (.network_mode == null)
    and (all((.volumes // [])[]; .type == "volume"))] | all)
' >/dev/null
python3 -m detection_lab.bundle "$work/first"
python3 -m detection_lab.bundle "$work/second"
for name in demo.zip SHA256SUMS; do
  cmp "$work/first/$name" "$work/second/$name"
done
mkdir -p "$work/readback"
printf 'synthetic fault: unexpected bytes in current artifact\n' > "$work/candidate.zip"

compose pull floci
compose up -d --wait --wait-timeout 120
bucket="$project-artifacts"

# URL, region and credentials are fixed lab-only values inside the emulator.
s3() {
  local method="$1" object="$2"
  shift 2
  compose exec -T floci curl --fail-with-body --silent --show-error --noproxy '*' --max-time 15 \
    --aws-sigv4 aws:amz:us-east-1:s3 --user test:test \
    --request "$method" "$@" "http://127.0.0.1:4566/$bucket${object:+/$object}"
}
logs() {
  compose exec -T floci curl --fail-with-body --silent --show-error --noproxy '*' --max-time 15 \
    --aws-sigv4 aws:amz:us-east-1:logs --user test:test \
    -H 'Content-Type: application/x-amz-json-1.1' -H "X-Amz-Target: Logs_20140328.$1" \
    --data-binary "$2" http://127.0.0.1:4566/
}

digest="$(cut -d ' ' -f1 "$work/first/SHA256SUMS")"
candidate_digest="$(sha256sum "$work/candidate.zip" | cut -d ' ' -f1)"
log_group='/detection-lab/floci-artifacts'
stream="$(jq -cn --arg group "$log_group" --arg stream "$project" '{logGroupName:$group,logStreamName:$stream}')"
record() {
  local marker="$1" checksum="$2" event_time message
  event_time="$(python3 -c 'import time; print(time.time_ns() // 1000000)')"
  message="$(jq -cn --arg phase "$marker" --arg sha256 "$checksum" '{phase:$phase,sha256:$sha256}')"
  logs PutLogEvents "$(jq --arg message "$message" --argjson ts "$event_time" '. + {logEvents:[{timestamp:$ts,message:$message}]}' <<< "$stream")" |
    jq -e '(.rejectedLogEventsInfo // {}) == {}' >/dev/null
}
verify_readback() {
  # The expected digest comes from the locally built artifact, not the mutable S3 key.
  (cd "$work/readback" && sha256sum --strict --check "$work/first/SHA256SUMS")
}

logs CreateLogGroup "$(jq -cn --arg group "$log_group" '{logGroupName:$group}')" >/dev/null
logs CreateLogStream "$stream" >/dev/null
s3 PUT '' >/dev/null
s3 PUT releases/baseline/demo.zip --data-binary @- < "$work/first/demo.zip" >/dev/null
s3 PUT releases/baseline/SHA256SUMS --data-binary @- < "$work/first/SHA256SUMS" >/dev/null
s3 PUT releases/current/demo.zip --data-binary @- < "$work/first/demo.zip" >/dev/null
s3 GET releases/current/demo.zip > "$work/readback/demo.zip"
verify_readback
cmp "$work/first/demo.zip" "$work/readback/demo.zip"
echo "PASS baseline: S3 current matches deterministic SHA-256 $digest"
record baseline-verified "$digest"

# Simulate a bad release already reaching the isolated current key. Prove it is the
# injected object (and not a read error) before requiring the expected checksum failure.
s3 PUT releases/current/demo.zip --data-binary @- < "$work/candidate.zip" >/dev/null
s3 GET releases/current/demo.zip > "$work/readback/demo.zip"
cmp "$work/candidate.zip" "$work/readback/demo.zip"
status=0
verify_readback >/dev/null 2>&1 || status=$?
[[ "$status" == 1 && "$candidate_digest" != "$digest" ]]
echo "PASS candidate: observed the synthetic invalid object, rejected by trusted digest"
record invalid-detected "$candidate_digest"

# Recover from the independent backup key; the candidate never rewrites it.
s3 GET releases/baseline/SHA256SUMS > "$work/readback/SHA256SUMS"
cmp "$work/first/SHA256SUMS" "$work/readback/SHA256SUMS"
s3 GET releases/baseline/demo.zip > "$work/readback/demo.zip"
verify_readback
s3 PUT releases/current/demo.zip --data-binary @- < "$work/readback/demo.zip" >/dev/null
s3 GET releases/current/demo.zip > "$work/readback/demo.zip"
verify_readback
cmp "$work/first/demo.zip" "$work/readback/demo.zip"
echo 'PASS rollback: backed-up bytes republished; reread equals the exact baseline'
record rollback-verified "$digest"

logs GetLogEvents "$(jq '. + {startFromHead:true}' <<< "$stream")" |
  jq -e --arg good "$digest" --arg bad "$candidate_digest" '
    (.events | map(.message | fromjson) | sort_by(.phase)) == [
      {phase:"baseline-verified",sha256:$good},
      {phase:"invalid-detected",sha256:$bad},
      {phase:"rollback-verified",sha256:$good}
    ]' >/dev/null
echo 'PASS Floci CloudWatch Logs: three synthetic release markers read back'
