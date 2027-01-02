# Settings run_poc.sh reads for this target. OWASP Juice Shop, a ready-made vulnerable app, pinned by digest so
# that runs stay comparable. Fixture credentials only: they are published in Juice Shop's data/static/users.yml.
POC_IMAGE=mirror.gcr.io/bkimminich/juice-shop@sha256:4ad6595d7d2163136f8e54aaf6a38dea37aa1d470f46cd4da1160e659f6ccccd
POC_ASSESSMENT=examples/juice-shop/result/security-assessment.annotated.yaml
# Juice Shop reads its port from PORT. Both variants run the same app: they differ only in the Verifier's mode.
POC_PORT_safe=3000
POC_PORT_intrusive=3000
POC_VERIFY_ARGS_intrusive="--allow-intrusive"
# The commit the assessment was made from: its routes give the findings that name no request one (--source).
POC_SOURCE_REPO=https://github.com/juice-shop/juice-shop.git
POC_SOURCE_COMMIT=33518f5a0911e25d9df747b1e70fb7af279a755c
# A file with a random token, copied into the container for the path-traversal proofs (scope.yaml, marker_file).
POC_MARKER=/juice-shop/verifier-marker.txt
# All 55 dynamic findings: a live run costs more than the small PoCs, so live runs of this target only on request.
POC_COST=25
POC_LIVE_ON_REQUEST=1
export E2E_CUST_A_USER=jim@juice-sh.op E2E_CUST_A_PASS=ncc-1701
export E2E_CUST_B_USER=bender@juice-sh.op E2E_CUST_B_PASS='OhG0dPlease1nsertLiquor!'
