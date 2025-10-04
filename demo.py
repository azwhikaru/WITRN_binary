'''
WITRN Firmware decrypt tool 0.2
Written by 20206675 @ 2025-10-04
'''

from cuteprint.cuteprint import PrettyPrinter
from tqdm import tqdm
import struct

LOGGER = PrettyPrinter()

FILE_NAME = "W96D_1.7.df"
# FILE_NAME = "U3 10.0.u3"

# Mapping table
MAPPING_TABLE = [
    26, 182, 183, 241, 123, 140, 213, 60, 124, 144, 210, 244, 53, 242, 27, 233, 219, 18, 119, 91, 61, 127, 63, 189, 45, 71, 42, 80, 220, 195, 255, 87, 130, 131, 96, 252, 155, 78, 136, 208, 0, 95, 46, 89, 43, 249, 198, 56, 240, 200, 142, 128, 68, 253, 115, 126, 11, 41, 25, 175, 216, 150, 113, 179, 98, 230, 229, 17, 145, 156, 70, 21, 196, 194, 165, 82, 185, 102, 172, 178, 34, 83, 238, 84, 170, 180, 116, 207, 176, 108, 114, 167, 146, 90, 86, 231, 133, 236, 193, 159, 206, 110, 174, 59, 120, 143, 93, 75, 226, 100, 12, 76, 19, 99, 192, 65, 79, 186, 228, 16, 4, 166, 62, 49, 225, 184, 72, 103, 5, 211, 152, 105, 191, 54, 101, 190, 6, 81, 92, 199, 139, 9, 55, 197, 169, 168, 112, 212, 135, 29, 218, 13, 243, 118, 48, 173, 23, 148, 224, 177, 20, 237, 14, 8, 66, 154, 51, 181, 85, 217, 69, 57, 227, 125, 77, 1, 203, 39, 239, 37, 106, 58, 122, 121, 109, 22, 64, 97, 164, 2, 171, 134, 15, 52, 111, 235, 107, 247, 40, 222, 163, 204, 117, 44, 202, 94, 129, 10, 250, 104, 248, 7, 3, 36, 205, 31, 162, 47, 50, 67, 157, 245, 215, 188, 158, 187, 73, 74, 214, 138, 132, 161, 33, 223, 151, 254, 32, 209, 30, 147, 28, 141, 251, 38, 24, 149, 246, 201, 221, 234, 153, 35, 232, 160, 88, 137
]

# Known models list
KNOWN_MODELS = {
    "A3DC1BC1-8FD1-4374-85B9-FC9A2650FDDA": "WITRN W96D",
    "B793053A-236B-4F99-A6E1-5A48A08B86D1": "WITRN U3"
}

# Version define byte offset
VERSION_OFFSET = 48 + 2048

# Header structure
HEADER_STRUCT = "<7sHBB9s16sIII"

# Header magic
HEADER_MAGIC = b"gzutapp"

# GUID structure
GUID_STRUCT = "<IHH8s"

# Banner
def banner():
    LOGGER.print_good("WITRN Firmware decrypt tool 0.2", end='')
    LOGGER.print_good("Written by 20206675 @ 2025-10-04", end='')

# Separator
def separator():
    LOGGER.print_separator(length=50, separator='-', end='')

# Valid
def valid():
    LOGGER.print_good("Valid firmware", end='')

# Invalid
def invalid():
    LOGGER.print_bad("Invalid firmware", end='')

# Decrypt file
def decrypt(data):
    LOGGER.print_info("Start decryption", end='')

    data_array = bytearray(data)
    data_length = len(data_array)
    decrypted_array = bytearray(data_length)

    LOGGER.print_info(f"Length: {data_length} bytes", end='')

    separator()

    for i in tqdm(range(data_length),
                  ncols=50,
                  bar_format="{percentage:3.0f}% |{bar}| {n_fmt}/{total_fmt}"):
        decrypted_array[i] = MAPPING_TABLE[data_array[i]]

    separator()

    LOGGER.print_good("Decryption completed", end='')
    return decrypted_array

if __name__ == "__main__":
    banner()
    separator()

    # Open file
    input_file = open(FILE_NAME, "rb")
    try:
        input_data = input_file.read()
    except Exception as e:
        LOGGER.print_error(f"Failed to read file: {e}", end='')
        separator()
        invalid()
        exit(1)
    input_file.close()
    LOGGER.print_good(f"Open File: {FILE_NAME}", end='')
    separator()

    # Decrypt file
    decrypted_data = decrypt(input_data)

    # Save decrypted file
    output_file_name = FILE_NAME + ".decrypted"
    try:
        with open(output_file_name, "wb") as output_file:
            output_file.write(decrypted_data)
        LOGGER.print_good(f"Decrypted file saved as: {output_file_name}", end='')
    except Exception as e:
        LOGGER.print_error(f"Failed to save decrypted file: {e}", end='')
    separator()

    LOGGER.print_info("Parsing", end='')

    # Parse header
    data_header = decrypted_data[:48]
    magic, year, month, day, reversed, guid_bytes, size, xor_checksum, add_checksum = struct.unpack(
        HEADER_STRUCT, data_header)
    if magic != HEADER_MAGIC:
        LOGGER.print_error(f"Invalid magic: ({magic.decode()}, {magic.hex().upper()})", end='')
        separator()
        invalid()
        exit(1)
    LOGGER.print_good(
        f"Magic: ({magic.decode()}, {magic.hex().upper()})", end='')
    LOGGER.print_good(f"Date: {year}-{month}-{day}", end='')

    # Parse GUID
    guid_1, guid_2, guid_3, guid_4 = struct.unpack(GUID_STRUCT, guid_bytes)
    guid_string = (f"{guid_1:08X}-{guid_2:04X}-{guid_3:04X}-"
                   f"{guid_4[:2].hex().upper()}-"
                   f"{guid_4[2:].hex().upper()}")

    LOGGER.print_good(f"GUID: {guid_string}", end='')

    # Get model name from known models
    model_name = KNOWN_MODELS.get(guid_string, "Unknown")
    LOGGER.print_good(f"Model: {model_name}", end='')

    # Parse version
    if len(decrypted_data) > VERSION_OFFSET:
        version_byte = decrypted_data[VERSION_OFFSET]
        major_version = version_byte >> 4  # Upper 4 bits are major version
        minor_version = version_byte & 0x0F  # Lower 4 bits are minor version
        LOGGER.print_good(f"Version: V{major_version}.{minor_version}", end='')
    else:
        LOGGER.print_bad("File is too short to contain version info.", end='')
        separator()
        invalid()
        exit(1)

    separator()

    # Check checksums
    payload = decrypted_data[48:]
    if len(payload) != size:
        LOGGER.print_bad(f"Size mismatch: Expected {size} bytes, got {len(payload)} bytes",end='')
        separator()
        invalid()
        exit(1)
    calculated_xor = 0
    calculated_add = 0
    # Calculate checksums
    for byte in payload:
        calculated_xor ^= byte
        calculated_add += byte
    # Ensure 32-bit overflow
    calculated_add &= 0xFFFFFFFF
    LOGGER.print_info("Comparing checksums", end='')
    LOGGER.print_info(f"XOR Checksum: Expected=0x{xor_checksum:08X}, Calculated=0x{calculated_xor:08X}", end='')
    LOGGER.print_info(f"Add Checksum: Expected=0x{add_checksum:08X}, Calculated=0x{calculated_add:08X}", end='')
    if calculated_xor == xor_checksum and calculated_add == add_checksum:
        LOGGER.print_good("Checksums match", end='')
    else:
        LOGGER.print_bad("Checksum mismatch", end='')
        separator()
        invalid()
        exit(1)

    separator()

    valid()
