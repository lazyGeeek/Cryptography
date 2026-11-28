#!/usr/bin/python3

from pathlib import Path
import sys

from pwn import process

def decode(start_index, size):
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
            # print(f'Flag hash on index {0}: {target_value}')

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


if __name__ == "__main__":
    start_index = int(input("Select start index of flag: "))
    size = int(input("Select size of the flag: "))
    decode(start_index, size)
