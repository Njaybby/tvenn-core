#!/usr/bin/env python3
"""Compares the contracts running on QMS Testnet 2 with this repo's build, byte for byte.

usage: forge build && python3 script/check_live.py
Values a contract is given when deployed (its immutables) are printed instead of compared.
"""
import json
import sys
import urllib.request
from pathlib import Path

RPC = "https://rpc.testnet.qms.finance"
OUT = Path(__file__).resolve().parent.parent / "out"
LIVE = {
    "MLDSA44Verifier": "0xDc1CcdcEbAff06356563a85489F329dda01bE18c",
    "FaceCardFactory": "0x0c565485446F0628E5Bb7c6c6dDbE8e8064E263C",
    "FaceCardAccount": "0x705219429e71Fc94e365a09Ce52d9b4daf6d75e2",
    "Canary": "0xdfC7e3F2b70510F634F8E7b9eD5f3a365B53B496",
    "CanaryLog": "0x90abe8fe8dd44f2902f008dff7e4f7ad8a74a474",
}


def code_at(address):
    body = {"jsonrpc": "2.0", "id": 1, "method": "eth_getCode", "params": [address, "latest"]}
    headers = {"content-type": "application/json", "user-agent": "check-live"}
    request = urllib.request.Request(RPC, json.dumps(body).encode(), headers)
    with urllib.request.urlopen(request, timeout=30) as answer:
        return bytearray.fromhex(json.load(answer)["result"][2:])


failed = False
for name, address in LIVE.items():
    built = json.loads((OUT / f"{name}.sol" / f"{name}.json").read_text())["deployedBytecode"]
    ours, live, values = bytearray.fromhex(built["object"][2:]), code_at(address), []
    same_size = len(ours) == len(live)
    if same_size:
        for places in built.get("immutableReferences", {}).values():
            word = live[places[0]["start"] :][: places[0]["length"]].hex()
            values.append("0x" + (word[24:] if word.startswith("0" * 24) else word))
            for p in places:
                live[p["start"] : p["start"] + p["length"]] = bytes(p["length"])
    same = same_size and ours == live
    failed |= not same
    print(f"{'same     ' if same else 'DIFFERENT'} {name:16} {address}  {len(live)} bytes")
    for value in values:
        print(f"            set at deployment: {value}")
sys.exit(failed)
