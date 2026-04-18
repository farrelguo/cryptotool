"""16进制工具函数"""


def is_valid_hex(s: str) -> bool:
    """检查字符串是否为有效的16进制格式"""
    if not s:
        return True  # 空字符串视为有效
    try:
        int(s, 16)
        return True
    except ValueError:
        return False


def hex_to_bytes(hex_str: str) -> bytes:
    """将16进制字符串转换为字节"""
    if not hex_str:
        return b''
    return bytes.fromhex(hex_str)


def bytes_to_hex(data: bytes) -> str:
    """将字节转换为16进制字符串"""
    return data.hex().upper()


def validate_hex_input(hex_str: str, field_name: str) -> tuple[bool, str]:
    """
    验证16进制输入
    返回: (是否有效, 错误消息)
    """
    if not hex_str:
        return True, ""

    hex_str = hex_str.strip()
    if not is_valid_hex(hex_str):
        return False, f"{field_name}包含无效的16进制字符"

    # 检查长度是否为偶数（16进制字符串长度必须是偶数）
    if len(hex_str) % 2 != 0:
        return False, f"{field_name}长度必须是偶数"

    return True, ""
