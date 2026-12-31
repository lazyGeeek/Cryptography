#!/usr/bin/python3

from base64 import b64decode
from pathlib import Path

import requests
import subprocess
import sys
import time

def get_random_url_result(url: str):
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

def get_prefix_url_result(url: str):
    response = requests.get(url)
    response.raise_for_status()
    body = response.text

    start_marker = "<b>Encrypted backup:</b><pre>"
    end_marker = "</pre>"

    start = body.find(start_marker)
    end = body.find(end_marker, start + len(start_marker))

    if start == -1 or end == -1:
        return None

    return body[start + len(start_marker):end]

def post_prefix_url_result(url: str, content: str):
    response = requests.post(url, data={"content": content})
    response.raise_for_status()
    body = response.text

    start_marker = "<b>Encrypted backup:</b><pre>"
    end_marker = "</pre>"

    start = body.find(start_marker)
    end = body.find(end_marker, start + len(start_marker))

    if start == -1 or end == -1:
        return None

    return body[start + len(start_marker):end]

def decode_random(start_index: int, size: int):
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
            url = f"http://challenge.localhost:1337/random?query=SUBSTRING(flag,{i},1)"
            target_value = get_random_url_result(url)

            if target_value == None:
                break;

            for n in range(1, 256):
                if chr(n) in '\n\r#&\'':
                    continue

                ch = chr(n)
                url = f"http://challenge.localhost:1337/random?query='{ch}'+--+-"
                res = get_random_url_result(url)

                if res == None:
                    continue

                if res == target_value:
                    final_result += ch
                    break

        print(f'Final result: {final_result}')

    finally:
        proc.terminate()
        proc.wait()

def decode_prefix():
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

        url = f"http://challenge.localhost:1337/prefix"
        url_reset = "http://challenge.localhost:1337/reset"
        target_value = get_prefix_url_result(url)

        if target_value == None:
            raise ValueError("Server value is empty")
        encrypted_flag = b64decode(target_value).hex()

        flag_padding = 0
        tmp_flag = encrypted_flag

        while len(tmp_flag) <= len(encrypted_flag):
            target_value = post_prefix_url_result(url, '')
            if target_value == None:
                raise ValueError("Server value is empty")
            tmp_flag = b64decode(target_value).hex()
            flag_padding += 1

        flag_padding -= 1
        block_size = len(tmp_flag) - len(encrypted_flag)
        tmp_flag = None

        post_prefix_url_result(url_reset, "")

        pattern = ''
        encrypted_pattern = ''

        while (len(encrypted_pattern) < (len(encrypted_flag) * 2)):
            pattern += str('|' * 16)
            target_value = post_prefix_url_result(url, '|' * 15)
            if target_value == None:
                raise ValueError("Server value is empty")
            encrypted_pattern = b64decode(target_value).hex()

        encrypted_pattern_size = len(encrypted_pattern) - len(encrypted_flag)
        post_prefix_url_result(url_reset, "")

        pattern = pattern[:-1]
        while len(pattern) - flag_padding > 0:
            target_value = post_prefix_url_result(url, pattern[:-1])
            if target_value == None:
                raise ValueError("Server value is empty")
            encrypted_flag = b64decode(target_value).hex()
            tmp_flag = encrypted_flag[0:encrypted_pattern_size]
            post_prefix_url_result(url_reset, "")

            for n in range(33, 128):
                ch = chr(n)

                target_value = post_prefix_url_result(url, str(pattern + final_result + ch))
                if target_value == None:
                    raise ValueError("Server value is empty")

                encrypted_pattern = b64decode(target_value).hex()
                encrypted_pattern = encrypted_pattern[0:encrypted_pattern_size]

                if encrypted_pattern == tmp_flag:
                    final_result += ch
                    post_prefix_url_result(url_reset, "")
                    break

                post_prefix_url_result(url_reset, "")

            pattern = pattern[:-1]
            post_prefix_url_result(url_reset, "")

        print(f'Final result: {final_result}')

    finally:
        proc.terminate()
        proc.wait()

if __name__ == "__main__":
    # start_index = int(input("Select start index of flag: "))
    # size = int(input("Select size of the flag: "))

    # if start_index <= 0:
    #     start_index = 1

    # if start_index <= 0:
    #     size = 1

    print("Select decode type")
    print("1. Random text")
    print("2. Prefix")

    decode_type = int(input("Choice: "))
    start_index = 0
    size = 50

    if decode_type == 1:
        decode_random(start_index, size)
    elif decode_type == 2:
        decode_prefix()
    else:
        print("Incorrect type. Exiting...")

