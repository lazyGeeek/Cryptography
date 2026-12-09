#!/usr/bin/python3

from pathlib import Path

import requests
import subprocess
import sys
import time

def get_url_result(url: str):
    response = requests.get(url)
    response.raise_for_status()
    body = response.text

    start_marker = "<b>Results:</b><pre>"
    end_marker = "</pre>"

    start = body.find(start_marker)
    end = body.find(end_marker, start + len(start_marker))

    if start == -1 or end == -1:
        return None

    return body[start + len(start_marker):end]


def decode(start_index: int, size: int):
    script_dir = Path(__file__).resolve().parent
    proc = subprocess.Popen([sys.executable, str(script_dir / "aes_ecb_cpa_http.py")],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.STDOUT,
        text=True
    )

    time.sleep(1) # Give time to start a server

    final_result = ''

    try:
        if proc.poll() is not None:
            raise RuntimeError("Server exited:\n" + (proc.stdout.read() or ""))

        for i in range(start_index, start_index + size):
            url = f"http://challenge.localhost:1337/?query=SUBSTRING(flag,{i},1)"
            target_value = get_url_result(url)

            if target_value == None:
                break;

            for n in range(1, 256):
                if chr(n) in '\n\r#&\'':
                    continue

                ch = chr(n)
                url = f"http://challenge.localhost:1337/?query='{ch}'+--+-"
                res = get_url_result(url)

                if res == None:
                    continue

                if res == target_value:
                    final_result += ch
                    break

        print(f'Final result: {final_result}')

    finally:
        proc.terminate()
        proc.wait()

if __name__ == "__main__":
    start_index = int(input("Select start index of flag: "))
    size = int(input("Select size of the flag: "))

    if start_index <= 0:
        start_index = 1

    if start_index <= 0:
        size = 1

    decode(start_index, size)

