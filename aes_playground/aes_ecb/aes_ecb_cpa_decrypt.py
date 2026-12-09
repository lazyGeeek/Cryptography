#!/usr/bin/python3

from pathlib import Path
import sys

from pwn import process

def decode_random(start_index: int, size: int):
    script_dir = Path(__file__).resolve().parent
    p = process([sys.executable, str(script_dir / "aes_ecb_cpa_gen.py")], cwd=str(script_dir))
    final_result = ''

    try:
        for i in range(start_index, size):
            p.sendlineafter(b'Choice? ', b'2')
            p.sendlineafter(b'Index? ', str(i).encode())
            p.sendlineafter(b'Length? ', b'1')
            p.recvuntil(b'Result hex: ')
            target_value = p.recvline().strip().decode()

            for n in range(1, 256):
                if chr(n) in '\n\r':
                    continue

                p.sendlineafter(b'Choice? ', b'1')
                p.sendlineafter(b'Data? ', chr(n).encode())
                p.recvuntil(b'Result hex: ')
                res = p.recvline().strip().decode()

                if res == target_value:
                    final_result += chr(n)
                    break

        p.sendlineafter(b'Choice? ', b'0')
        p.wait_for_close()

        print(f'Final result: {final_result}')
    finally:
        p.close()

def decode_suffix(start_index: int, size: int):
    start_index += 1
    size += 1

    script_dir = Path(__file__).resolve().parent
    p = process([sys.executable, str(script_dir / "aes_ecb_cpa_gen.py")], cwd=str(script_dir))
    final_result = ''

    try:
        for i in range(start_index, size):
            p.sendlineafter(b'Choice? ', b'3')
            p.sendlineafter(b'Length? ', str(i).encode())
            p.recvuntil(b'Result hex: ')
            target_value = p.recvline().strip().decode()

            for n in range(1, 256):
                if chr(n) in '\n\r':
                    continue

                test_value = str(chr(n)) + final_result
                p.sendlineafter(b'Choice? ', b'1')
                p.sendlineafter(b'Data? ', test_value.encode())
                p.recvuntil(b'Result hex: ')
                res = p.recvline().strip().decode()

                if res == target_value:
                    if chr(n) != '\t':
                        final_result = test_value
                    break

        p.sendlineafter(b'Choice? ', b'0')
        p.wait_for_close()

        print(f'Final result: {final_result}')
    finally:
        p.close()

if __name__ == "__main__":
    print("Select decode type")
    print("1. Random text")
    print("2. Suffix")
    decode_type = int(input("Choice: "))
    start_index = 0 # int(input("Select start index of flag: "))
    size = 50 # int(input("Select size of the flag: "))

    if decode_type == 1:
        decode_random(start_index, size)
    elif decode_type == 2:
        decode_suffix(start_index, size)
    else:
        print("Incorrect type. Exiting...")

