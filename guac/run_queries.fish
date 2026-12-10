#!/usr/bin/env fish
set -l script_dir (dirname (status -f))
set -l queries_file "$script_dir/queries.gql"
set -l out_dir "$script_dir/outputs"
set -l endpoint "http://localhost:8080/query"

mkdir -p "$out_dir"

set -l jobs \
    "IngestedPackages:01_ingested_packages.json" \
    "IsDependencyEdges:02_is_dependency.json" \
    "CertifyVulnOSV:03_certify_vuln.json" \
    "Scorecards:04_scorecards.json"

for job in $jobs
    set -l parts (string split ":" -- "$job")
    set -l op_name "$parts[1]"
    set -l out_name "$parts[2]"
    set -l payload (python3 -c 'import json, sys; print(json.dumps({"query": open(sys.argv[1]).read(), "operationName": sys.argv[2]}))' "$queries_file" "$op_name")
    curl -sS -f "$endpoint" -X POST -H 'content-type: application/json' --data "$payload" \
        | python3 -m json.tool > "$out_dir/$out_name"
    or exit 1
    echo "Wrote $out_dir/$out_name"
end
