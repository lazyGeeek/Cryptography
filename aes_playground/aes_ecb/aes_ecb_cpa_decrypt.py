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

def decode_preffix():
    script_dir = Path(__file__).resolve().parent
    p = process([sys.executable, str(script_dir / "aes_ecb_cpa_gen.py")], cwd=str(script_dir))
    final_result = ''

    try:
        # Create text string to add to flag.
        # Find the size of the block size
        p.sendlineafter(b'Choice? ', b'4')
        p.sendlineafter(b'Data? ', b'')
        p.recvuntil(b'Result hex: ')
        encrypted_flag = p.recvline().strip().decode()

        flag_padding = 0
        tmp_flag = encrypted_flag

        while len(tmp_flag) <= len(encrypted_flag):
            p.sendlineafter(b'Choice? ', b'4')
            p.sendlineafter(b'Data? ', str('0' * flag_padding).encode())
            p.recvuntil(b'Result hex: ')
            tmp_flag = p.recvline().strip().decode()
            flag_padding += 1

        flag_padding -= 2

        tmp_flag = None

        p.sendlineafter(b'Choice? ', b'1')
        p.sendlineafter(b'Data? ', b'')
        p.recvuntil(b'Result hex: ')
        block_size = len(p.recvline().strip().decode())

        # Using 16 characters as default block size
        # Can add 1 to make calculation more accurate
        pattern = '0' * 16
        encrypted_pattern = ""

        while (len(pattern) - block_size) < 256:
            p.sendlineafter(b'Choice? ', b'1')
            new_pattern = pattern + str('0' * 16)
            p.sendlineafter(b'Data? ', new_pattern.encode())
            p.recvuntil(b'Result hex: ')
            encrypted_pattern = p.recvline().strip().decode()

            if (len(encrypted_pattern) - block_size) > len(encrypted_flag):
                break

            pattern = new_pattern

        pattern = pattern[:-1]
        while len(pattern) - flag_padding > 0:
            p.sendlineafter(b'Choice? ', b'4')
            p.sendlineafter(b'Data? ', pattern.encode())
            p.recvuntil(b'Result hex: ')
            encrypted_flag = p.recvline().strip().decode()

            for n in range(33, 128):
                ch = chr(n)
                if ch in '\n\r':
                    continue

                p.sendlineafter(b'Choice? ', b'1')
                p.sendlineafter(b'Data? ', str(pattern + final_result + ch).encode())
                p.recvuntil(b'Result hex: ')
                encrypted_pattern = p.recvline().strip().decode()
                encrypted_pattern = encrypted_pattern[:-block_size]
                tmp_flag = encrypted_flag[0:len(encrypted_pattern)]

                if encrypted_pattern == tmp_flag:
                    final_result += ch
                    break

            pattern = pattern[:-1]

        p.sendlineafter(b'Choice? ', b'0')
        p.wait_for_close()

        print(f'Final result: {final_result}')
    finally:
        p.close()

def decode_preffix_in_hex():
    script_dir = Path(__file__).resolve().parent
    p = process([sys.executable, str(script_dir / "aes_ecb_cpa_gen.py")], cwd=str(script_dir))
    final_result = b''

    try:
        # Create text string to add to flag.
        # Find the size of the block size
        p.sendlineafter(b'Choice? ', b'5')
        p.sendlineafter(b'Data? ', b'')
        p.recvuntil(b'Result hex: ')
        encrypted_flag = p.recvline().strip().decode()

        flag_padding = 0
        tmp_flag = encrypted_flag

        while len(tmp_flag) <= len(encrypted_flag):
            p.sendlineafter(b'Choice? ', b'5')
            p.sendlineafter(b'Data? ', (b'0' * flag_padding).hex().encode())
            p.recvuntil(b'Result hex: ')
            tmp_flag = p.recvline().strip().decode()
            flag_padding += 1

        flag_padding -= 2
        block_size = len(tmp_flag) - len(encrypted_flag)
        tmp_flag = None

        pattern = b''
        encrypted_pattern = ''

        while (len(encrypted_pattern) < (len(encrypted_flag) * 2)):
            pattern += (b'0' * 16)
            p.sendlineafter(b'Choice? ', b'5')
            p.sendlineafter(b'Data? ', pattern.hex().encode())
            p.recvuntil(b'Result hex: ')
            encrypted_pattern = p.recvline().strip().decode()

        encrypted_pattern_size = len(encrypted_pattern) - len(encrypted_flag)

        pattern = pattern[:-1]
        while len(pattern) - flag_padding > 0:
            p.sendlineafter(b'Choice? ', b'5')
            p.sendlineafter(b'Data? ', pattern.hex().encode())
            p.recvuntil(b'Result hex: ')
            encrypted_flag = p.recvline().strip().decode()
            tmp_flag = encrypted_flag[0:encrypted_pattern_size]

            for n in range(0x21, 0x80): # range(33, 128):
                ch = bytes([n])

                p.sendlineafter(b'Choice? ', b'5')
                p.sendlineafter(b'Data? ', (pattern + final_result + ch).hex().encode())
                p.recvuntil(b'Result hex: ')
                encrypted_pattern = p.recvline().strip().decode()
                encrypted_pattern = encrypted_pattern[0:encrypted_pattern_size]

                if encrypted_pattern == tmp_flag:
                    final_result += ch
                    break

            pattern = pattern[:-1]

        p.close()
        p.wait_for_close()

        print(f'Final result: {final_result.decode()}')
    finally:
        p.close()

if __name__ == "__main__":
    print("Select decode type")
    print("1. Random text")
    print("2. Suffix")
    print("3. Preffix")
    print("4. Preffix in hex")
    decode_type = int(input("Choice: "))
    start_index = 0 # int(input("Select start index of flag: "))
    size = 50 # int(input("Select size of the flag: "))

    if decode_type == 1:
        decode_random(start_index, size)
    elif decode_type == 2:
        decode_suffix(start_index, size)
    elif decode_type == 3:
        decode_preffix()
    elif decode_type == 4:
        decode_preffix_in_hex()
    else:
        print("Incorrect type. Exiting...")

