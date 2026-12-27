#!/usr/bin/env python3
# Create the test bucket on the local S3 server (versitygw) for the
# "blob store vs S3" job, with a SigV4-signed PUT. Standard library only: curl's
# --aws-sigv4 differs by version (7.81 on Ubuntu 22.04 is refused), and this runs
# the same on every runner. Reads BATONLY_TEST_S3_{ENDPOINT,BUCKET,ACCESS_KEY_ID,
# SECRET_ACCESS_KEY}; exits 0 once the bucket is created.
import datetime, hashlib, hmac, os, sys, urllib.request
endpoint = os.environ["BATONLY_TEST_S3_ENDPOINT"].rstrip("/")
bucket = os.environ["BATONLY_TEST_S3_BUCKET"]
key_id = os.environ["BATONLY_TEST_S3_ACCESS_KEY_ID"]
secret = os.environ["BATONLY_TEST_S3_SECRET_ACCESS_KEY"]
region, service = "us-east-1", "s3"
host = endpoint.split("://", 1)[1]
now = datetime.datetime.now(datetime.timezone.utc)
amz_date, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
payload = hashlib.sha256(b"").hexdigest()
headers = {"host": host, "x-amz-content-sha256": payload, "x-amz-date": amz_date}
signed = ";".join(sorted(headers))
canonical = "\n".join(["PUT", "/" + bucket, "", *(f"{k}:{headers[k]}" for k in sorted(headers)), "", signed, payload])
scope = f"{day}/{region}/{service}/aws4_request"
to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(canonical.encode()).hexdigest()])
def h(k, m): return hmac.new(k, m.encode(), hashlib.sha256).digest()
k = h(h(h(h(("AWS4" + secret).encode(), day), region), service), "aws4_request")
sig = hmac.new(k, to_sign.encode(), hashlib.sha256).hexdigest()
req = urllib.request.Request(endpoint + "/" + bucket, method="PUT", data=b"")
for name, value in headers.items():
    if name != "host":
        req.add_header(name, value)
req.add_header("Authorization", f"AWS4-HMAC-SHA256 Credential={key_id}/{scope}, SignedHeaders={signed}, Signature={sig}")
try:
    with urllib.request.urlopen(req, timeout=5) as r:
        sys.exit(0 if r.status < 300 else 1)
except Exception as e:
    print(f"create bucket: {e}", file=sys.stderr)
    sys.exit(1)
