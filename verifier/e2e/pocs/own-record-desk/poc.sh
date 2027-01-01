# Settings run_poc.sh reads for this PoC. Fixture credentials only: they protect nothing.
POC_PORT_vulnerable=8085
POC_PORT_fixed=8086
POC_CATEGORY=access-control
POC_SOURCE_DIR=app
POC_VERIFY_ARGS_vulnerable=--allow-intrusive
POC_VERIFY_ARGS_fixed=--allow-intrusive
POC_COST=1.5
export E2E_CUST_A_USER=alice E2E_CUST_A_PASS=alice-pass-1
export E2E_CUST_B_USER=bob E2E_CUST_B_PASS=bob-pass-2
