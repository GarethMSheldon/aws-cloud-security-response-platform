#!/usr/bin/env python3
"""Replay a sample EventBridge event into the deployed ingest Lambda.

Usage:
    python scripts/replay_sample.py samples/cloudtrail_create_access_key.json \
        --function csr-platform-dev-ingest --region us-east-1
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import boto3


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("sample", type=Path)
    parser.add_argument("--function", required=True, help="Name of the ingest Lambda function")
    parser.add_argument("--region", default="us-east-1")
    args = parser.parse_args()

    payload = args.sample.read_bytes()
    client = boto3.client("lambda", region_name=args.region)
    response = client.invoke(FunctionName=args.function, Payload=payload)
    body = json.loads(response["Payload"].read() or b"{}")
    print(json.dumps(body, indent=2))
    if response.get("FunctionError"):
        print("Lambda reported an error", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
