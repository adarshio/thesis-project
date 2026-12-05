# lambda_split/handler.py
"""
AWS Lambda function: split plaintext into 4 equal byte-string parts.

Input event (POST body):
    {"data": "..."}      # UTF-8 string from Flask

Output body:
    {"parts": [b64_p0, b64_p1, b64_p2, b64_p3]}

The Flask app base64-decodes each part and passes the list of bytes to
hybrid.encrypt_with_parts(parts), so splitting happens here, not on EC2.

Deploy:
    zip -j split_fn.zip handler.py
    aws lambda create-function \\
        --function-name securetext-split \\
        --runtime python3.11 \\
        --handler handler.lambda_handler \\
        --role arn:aws:iam::<acct>:role/<lambda-exec> \\
        --zip-file fileb://split_fn.zip
"""
import json
import math
import base64


def split_bytes(data: bytes, n: int = 4):
    """Split bytes into n roughly equal parts (ceil-sized, order preserved)."""
    if not data:
        return [b""] * n
    size = math.ceil(len(data) / n)
    return [data[i * size:(i + 1) * size] for i in range(n)]


def lambda_handler(event, context):
    """
    Accepts either:
      - a direct invocation event dict: {"data": "..."}
      - an API Gateway POST event:      {"body": "...", ...}
    """
    try:
        # ---- unwrap API Gateway ----
        if isinstance(event, dict) and "body" in event and event.get("body"):
            body = event["body"]
            if event.get("isBase64Encoded"):
                body = base64.b64decode(body).decode("utf-8")
            payload = json.loads(body)
        else:
            payload = event

        text = payload.get("data", "")
        if not isinstance(text, str):
            raise ValueError("data must be a string")

        # ---- split ----
        raw = text.encode("utf-8")
        parts = split_bytes(raw, 4)

        # ---- encode parts ----
        b64_parts = [base64.b64encode(p).decode("ascii") for p in parts]

        result = {
            "parts":       b64_parts,
            "counts":      [len(p) for p in parts],
            "total_bytes": len(raw),
        }
    except Exception as e:
        return _resp(400, {"error": f"{type(e).__name__}: {e}"})

    return _resp(200, result)


def _resp(status, body):
    return {
        "statusCode": status,
        "headers":    {"Content-Type": "application/json"},
        "body":       json.dumps(body),
    }