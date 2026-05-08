"""SM2 密钥协商 Tab - GM/T 0003.3-2012"""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import customtkinter as ctk
from tkinter import messagebox
import secrets
import math

try:
    from gmssl.sm2 import CryptSM2
    from gmssl import sm3
    HAS_GMSSL = True
except ImportError:
    HAS_GMSSL = False

from utils.hex_utils import bytes_to_hex, hex_to_bytes, validate_hex_input

# SM2 标准曲线参数
SM2_N = 'FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123'
SM2_P = 'FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF'
SM2_G = '32c4ae2c1f1981195f9904466a39c9948fe30bbff2660be1715a4589334c74c7bc3736a2f4f6779c59bdcee36b692153d0a9877cc62a474002df32e52139f0a0'
SM2_A = 'FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC'
SM2_B = '28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93'

ECC_TABLE = {
    'n': SM2_N,
    'p': SM2_P,
    'g': SM2_G,
    'a': SM2_A,
    'b': SM2_B
}

# 阶 n 的比特长度
N_BITS = 256
# w = ⌈(⌈log2(n)⌉)/2⌉ - 1 = 128 - 1 = 127
W = 127


def int_to_hex(val: int, length: int = 0) -> str:
    """整数转16进制字符串，可选固定长度"""
    hex_str = format(val, 'x')
    if length > 0:
        hex_str = hex_str.zfill(length)
    return hex_str


def hex_to_int(hex_str: str) -> int:
    """16进制字符串转整数"""
    return int(hex_str, 16)


def generate_sm2_keypair():
    """生成 SM2 密钥对"""
    # 生成私钥 (32字节随机数，小于 n)
    n = hex_to_int(SM2_N)
    private_key = secrets.randbelow(n - 1) + 1
    private_key_hex = int_to_hex(private_key, 64)

    # 使用私钥计算公钥: P = d * G
    public_key = point_mul(private_key, SM2_G)

    return private_key_hex, public_key


def calc_z_value(id_hex: str, pub_key: str) -> str:
    """
    计算 SM2 的 Z 值
    Z = SM3(ENTL || ID || a || b || xG || yG || xA || yA)
    ID 为 16 进制格式
    """
    # ENTL: ID 的比特长度，2字节
    id_bytes = bytes.fromhex(id_hex)
    entl = len(id_bytes) * 8
    entl_hex = format(entl, '04x')

    # G 点坐标
    g_x = SM2_G[:64]
    g_y = SM2_G[64:]

    # 公钥坐标
    pub_x = pub_key[:64]
    pub_y = pub_key[64:]

    # 组合: ENTL || ID || a || b || xG || yG || xA || yA
    combined = entl_hex + id_hex + SM2_A + SM2_B + g_x + g_y + pub_x + pub_y

    # 转换为列表并计算 SM3
    combined_list = [int(combined[i:i+2], 16) for i in range(0, len(combined), 2)]
    z = sm3.sm3_hash(combined_list)

    return z


def kdf(z_hex: str, klen: int) -> str:
    """
    SM2 密钥派生函数 KDF
    输入: Z (16进制), klen (密钥比特长度)
    输出: klen 比特的密钥 (16进制)
    """
    # klen 比特，需要 ceil(klen/256) 次 SM3 运算
    ct = 1
    result = ''
    n_int = hex_to_int(SM2_N)

    # 计算需要多少次迭代
    iterations = (klen + 255) // 256

    for i in range(1, iterations + 1):
        # Z || ct
        ct_hex = format(ct, '08x')
        combined = z_hex + ct_hex
        combined_list = [int(combined[j:j+2], 16) for j in range(0, len(combined), 2)]
        result += sm3.sm3_hash(combined_list)
        ct += 1

    # 取前 klen 比特 (klen/4 个16进制字符)
    return result[:klen // 4]


def point_add(p1_hex: str, p2_hex: str) -> str:
    """椭圆曲线点加 - 手动实现"""
    # SM2 曲线参数
    p = hex_to_int(SM2_P)
    a = hex_to_int(SM2_A)

    # 提取坐标
    x1 = hex_to_int(p1_hex[:64])
    y1 = hex_to_int(p1_hex[64:])
    x2 = hex_to_int(p2_hex[:64])
    y2 = hex_to_int(p2_hex[64:])

    # 处理无穷远点
    if x1 == 0 and y1 == 0:
        return p2_hex
    if x2 == 0 and y2 == 0:
        return p1_hex

    # 计算 lambda (斜率)
    if x1 == x2:
        if (y1 + y2) % p == 0:
            # P + (-P) = O
            return '0' * 128
        # 切线斜率: lambda = (3*x1^2 + a) / (2*y1)
        numerator = (3 * x1 * x1 + a) % p
        denominator = (2 * y1) % p
    else:
        # 割线斜率: lambda = (y2 - y1) / (x2 - x1)
        numerator = (y2 - y1) % p
        denominator = (x2 - x1) % p

    # 模逆
    def mod_inverse(a_val, m):
        return pow(a_val, m - 2, m)

    inv_denominator = mod_inverse(denominator, p)
    lam = (numerator * inv_denominator) % p

    # 计算 x3, y3
    x3 = (lam * lam - x1 - x2) % p
    y3 = (lam * (x1 - x3) - y1) % p

    return int_to_hex(x3, 64) + int_to_hex(y3, 64)


def point_mul(k: int, point_hex: str) -> str:
    """椭圆曲线点乘 - 使用 Double-and-Add"""
    if k == 0:
        return '0' * 128

    result = '0' * 128  # 无穷远点
    addend = point_hex

    k = k % hex_to_int(SM2_N)  # 确保在阶范围内

    while k:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1

    return result


def sm2_key_exchange_ka(private_key_a: str, public_key_a: str,
                         private_key_b: str, public_key_b: str,
                         r_a: str, R_b: str,
                         id_a_hex: str, id_b_hex: str,
                         klen: int = 256) -> dict:
    """
    SM2 密钥交换 - A 方计算 (GM/T 0003.3-2012)
    返回: 包含所有中间结果的字典

    参数:
        private_key_a: A的长期私钥
        public_key_a: A的长期公钥
        private_key_b: B的长期私钥
        public_key_b: B的长期公钥
        r_a: A的临时私钥
        R_b: B的临时公钥
        id_a_hex: A的ID (16进制)
        id_b_hex: B的ID (16进制)
        klen: 密钥比特长度
    """
    # 计算 RA = rA * G
    r_a_int = hex_to_int(r_a)
    R_a = point_mul(r_a_int, SM2_G)

    n = hex_to_int(SM2_N)
    d_a = hex_to_int(private_key_a)

    # 计算 x̄1 = 2^w + (xRA & (2^w - 1)) - 基于自己的临时公钥
    x_ra = hex_to_int(R_a[:64])
    x_bar_1 = (2**W + (x_ra & ((2**W) - 1))) % n

    # 计算 x̄2 = 2^w + (xRB & (2^w - 1)) - 基于对方的临时公钥
    x_rb = hex_to_int(R_b[:64])
    x_bar_2 = (2**W + (x_rb & ((2**W) - 1))) % n

    # 计算 tA = (dA + x̄1 * rA) mod n
    t_a = (d_a + x_bar_1 * r_a_int) % n

    # 计算 V = tA * (PB + x̄2 * RB)
    x_bar_2_rb = point_mul(x_bar_2, R_b)
    pb_plus = point_add(public_key_b, x_bar_2_rb)
    V = point_mul(t_a, pb_plus)

    # 计算 ZA 和 ZB
    Z_A = calc_z_value(id_a_hex, public_key_a)
    Z_B = calc_z_value(id_b_hex, public_key_b)

    # 计算 K = KDF(Vx || Vy || ZA || ZB, klen)
    V_x = V[:64]
    V_y = V[64:]
    kdf_input = V_x + V_y + Z_A + Z_B
    K = kdf(kdf_input, klen)

    return {
        'R': R_a,
        'x_bar_1': int_to_hex(x_bar_1, 64),
        'x_bar_2': int_to_hex(x_bar_2, 64),
        't': int_to_hex(t_a, 64),
        'V': V,
        'Z_A': Z_A,
        'Z_B': Z_B,
        'kdf_input': kdf_input,
        'K': K
    }


def sm2_key_exchange_kb(private_key_a: str, public_key_a: str,
                         private_key_b: str, public_key_b: str,
                         R_a: str, r_b: str,
                         id_a_hex: str, id_b_hex: str,
                         klen: int = 256) -> dict:
    """
    SM2 密钥交换 - B 方计算 (GM/T 0003.3-2012)
    返回: 包含所有中间结果的字典
    """
    # 计算 RB
    r_b_int = hex_to_int(r_b)
    R_b = point_mul(r_b_int, SM2_G)

    n = hex_to_int(SM2_N)
    d_b = hex_to_int(private_key_b)

    # 计算 x̄1 = 2^w + (xRA & (2^w - 1)) - 基于对方的临时公钥
    x_ra = hex_to_int(R_a[:64])
    x_bar_1 = (2**W + (x_ra & ((2**W) - 1))) % n

    # 计算 x̄2 = 2^w + (xRB & (2^w - 1)) - 基于自己的临时公钥
    x_rb = hex_to_int(R_b[:64])
    x_bar_2 = (2**W + (x_rb & ((2**W) - 1))) % n

    # 计算 tB = (dB + x̄2 * rB) mod n
    t_b = (d_b + x_bar_2 * r_b_int) % n

    # 计算 V = tB * (PA + x̄1 * RA)
    x_bar_1_ra = point_mul(x_bar_1, R_a)
    pa_plus = point_add(public_key_a, x_bar_1_ra)
    V = point_mul(t_b, pa_plus)

    # 计算 ZA 和 ZB
    Z_A = calc_z_value(id_a_hex, public_key_a)
    Z_B = calc_z_value(id_b_hex, public_key_b)

    # 计算 K = KDF(Vx || Vy || ZA || ZB, klen)
    V_x = V[:64]
    V_y = V[64:]
    kdf_input = V_x + V_y + Z_A + Z_B
    K = kdf(kdf_input, klen)

    return {
        'R': R_b,
        'x_bar_1': int_to_hex(x_bar_1, 64),
        'x_bar_2': int_to_hex(x_bar_2, 64),
        't': int_to_hex(t_b, 64),
        'V': V,
        'Z_A': Z_A,
        'Z_B': Z_B,
        'kdf_input': kdf_input,
        'K': K
    }


class SM2KexTab(ctk.CTkFrame):
    def __init__(self, Main):
        super().__init__(Main)

        if not HAS_GMSSL:
            label = ctk.CTkLabel(self, text="错误: gmssl 库未安装，无法使用 SM2 功能")
            label.grid(row=0, column=0, padx=10, pady=10)
            return

        # 生成长期密钥对按钮
        self.btn_generate = ctk.CTkButton(self, text="生成长期密钥对", command=self._generate_keypairs, width=150)
        self.btn_generate.grid(row=0, column=0, columnspan=4, padx=10, pady=20)

        # Party A 标题
        self.label_party_a = ctk.CTkLabel(self, text="─────── Party A ───────", font=("", 12, "bold"))
        self.label_party_a.grid(row=1, column=0, columnspan=2, padx=10, pady=5)

        # Party B 标题
        self.label_party_b = ctk.CTkLabel(self, text="─────── Party B ───────", font=("", 12, "bold"))
        self.label_party_b.grid(row=1, column=2, columnspan=2, padx=10, pady=5)

        # Party A ID
        self.label_a_id = ctk.CTkLabel(self, text="ID (Hex):")
        self.label_a_id.grid(row=2, column=0, padx=10, pady=5, sticky="w")
        self.entry_a_id = ctk.CTkEntry(self, width=280)
        self.entry_a_id.insert(0, "414C494345")  # "ALICE" in hex
        self.entry_a_id.grid(row=2, column=1, padx=10, pady=5, sticky="w")

        # Party B ID
        self.label_b_id = ctk.CTkLabel(self, text="ID (Hex):")
        self.label_b_id.grid(row=2, column=2, padx=10, pady=5, sticky="w")
        self.entry_b_id = ctk.CTkEntry(self, width=280)
        self.entry_b_id.insert(0, "424F42")  # "BOB" in hex
        self.entry_b_id.grid(row=2, column=3, padx=10, pady=5, sticky="w")

        # Party A 长期私钥
        self.label_a_priv = ctk.CTkLabel(self, text="长期私钥:")
        self.label_a_priv.grid(row=3, column=0, padx=10, pady=5, sticky="w")
        self.entry_a_priv = ctk.CTkEntry(self, width=280)
        self.entry_a_priv.grid(row=3, column=1, padx=10, pady=5, sticky="w")

        # Party B 长期私钥
        self.label_b_priv = ctk.CTkLabel(self, text="长期私钥:")
        self.label_b_priv.grid(row=3, column=2, padx=10, pady=5, sticky="w")
        self.entry_b_priv = ctk.CTkEntry(self, width=280)
        self.entry_b_priv.grid(row=3, column=3, padx=10, pady=5, sticky="w")

        # Party A 长期公钥 X
        self.label_a_pub_x = ctk.CTkLabel(self, text="公钥 X:")
        self.label_a_pub_x.grid(row=4, column=0, padx=10, pady=5, sticky="w")
        self.entry_a_pub_x = ctk.CTkEntry(self, width=280)
        self.entry_a_pub_x.grid(row=4, column=1, padx=10, pady=5, sticky="w")

        # Party B 长期公钥 X
        self.label_b_pub_x = ctk.CTkLabel(self, text="公钥 X:")
        self.label_b_pub_x.grid(row=4, column=2, padx=10, pady=5, sticky="w")
        self.entry_b_pub_x = ctk.CTkEntry(self, width=280)
        self.entry_b_pub_x.grid(row=4, column=3, padx=10, pady=5, sticky="w")

        # Party A 长期公钥 Y
        self.label_a_pub_y = ctk.CTkLabel(self, text="公钥 Y:")
        self.label_a_pub_y.grid(row=5, column=0, padx=10, pady=5, sticky="w")
        self.entry_a_pub_y = ctk.CTkEntry(self, width=280)
        self.entry_a_pub_y.grid(row=5, column=1, padx=10, pady=5, sticky="w")

        # Party B 长期公钥 Y
        self.label_b_pub_y = ctk.CTkLabel(self, text="公钥 Y:")
        self.label_b_pub_y.grid(row=5, column=2, padx=10, pady=5, sticky="w")
        self.entry_b_pub_y = ctk.CTkEntry(self, width=280)
        self.entry_b_pub_y.grid(row=5, column=3, padx=10, pady=5, sticky="w")

        # 临时密钥区
        self.label_temp = ctk.CTkLabel(self, text="─────── 临时密钥 ───────", font=("", 12, "bold"))
        self.label_temp.grid(row=6, column=0, columnspan=4, padx=10, pady=5)

        # Party A 临时私钥
        self.label_a_temp_priv = ctk.CTkLabel(self, text="A临时私钥:")
        self.label_a_temp_priv.grid(row=7, column=0, padx=10, pady=5, sticky="w")
        self.entry_a_temp_priv = ctk.CTkEntry(self, width=280)
        self.entry_a_temp_priv.grid(row=7, column=1, padx=10, pady=5, sticky="w")

        # Party B 临时私钥
        self.label_b_temp_priv = ctk.CTkLabel(self, text="B临时私钥:")
        self.label_b_temp_priv.grid(row=7, column=2, padx=10, pady=5, sticky="w")
        self.entry_b_temp_priv = ctk.CTkEntry(self, width=280)
        self.entry_b_temp_priv.grid(row=7, column=3, padx=10, pady=5, sticky="w")

        # 密钥长度输入
        self.label_klen = ctk.CTkLabel(self, text="密钥长度(bit):")
        self.label_klen.grid(row=8, column=0, padx=10, pady=5, sticky="w")
        self.entry_klen = ctk.CTkEntry(self, width=280)
        self.entry_klen.insert(0, "256")
        self.entry_klen.grid(row=8, column=1, padx=10, pady=5, sticky="w")

        # 计算共享密钥按钮
        self.btn_derive = ctk.CTkButton(self, text="执行密钥交换", command=self._key_exchange, width=150)
        self.btn_derive.grid(row=9, column=0, columnspan=4, padx=10, pady=20)

        # 共享密钥输出
        self.label_shared = ctk.CTkLabel(self, text="共享密钥 (Hex):")
        self.label_shared.grid(row=10, column=0, padx=10, pady=10, sticky="w")
        self.entry_shared = ctk.CTkEntry(self, width=500)
        self.entry_shared.grid(row=10, column=1, columnspan=3, padx=10, pady=10, sticky="w")

        # ===== 中间过程结果 =====
        # 分隔线
        self.label_divider = ctk.CTkLabel(self, text="─────── 中间计算过程 ───────", font=("", 12, "bold"))
        self.label_divider.grid(row=11, column=0, columnspan=4, padx=10, pady=10)

        # 临时公钥 RA
        self.label_ra = ctk.CTkLabel(self, text="临时公钥 RA (A):")
        self.label_ra.grid(row=12, column=0, padx=10, pady=5, sticky="w")
        self.entry_ra = ctk.CTkEntry(self, width=280)
        self.entry_ra.grid(row=12, column=1, padx=10, pady=5, sticky="w")

        # 临时公钥 RB
        self.label_rb = ctk.CTkLabel(self, text="临时公钥 RB (B):")
        self.label_rb.grid(row=12, column=2, padx=10, pady=5, sticky="w")
        self.entry_rb = ctk.CTkEntry(self, width=280)
        self.entry_rb.grid(row=12, column=3, padx=10, pady=5, sticky="w")

        # x̄1 (基于RA)
        self.label_xbar1 = ctk.CTkLabel(self, text="x̄1 (基于RA):")
        self.label_xbar1.grid(row=13, column=0, padx=10, pady=5, sticky="w")
        self.entry_xbar1 = ctk.CTkEntry(self, width=280)
        self.entry_xbar1.grid(row=13, column=1, padx=10, pady=5, sticky="w")

        # x̄2 (基于RB)
        self.label_xbar2 = ctk.CTkLabel(self, text="x̄2 (基于RB):")
        self.label_xbar2.grid(row=13, column=2, padx=10, pady=5, sticky="w")
        self.entry_xbar2 = ctk.CTkEntry(self, width=280)
        self.entry_xbar2.grid(row=13, column=3, padx=10, pady=5, sticky="w")

        # tA
        self.label_ta = ctk.CTkLabel(self, text="tA:")
        self.label_ta.grid(row=14, column=0, padx=10, pady=5, sticky="w")
        self.entry_ta = ctk.CTkEntry(self, width=280)
        self.entry_ta.grid(row=14, column=1, padx=10, pady=5, sticky="w")

        # tB
        self.label_tb = ctk.CTkLabel(self, text="tB:")
        self.label_tb.grid(row=14, column=2, padx=10, pady=5, sticky="w")
        self.entry_tb = ctk.CTkEntry(self, width=280)
        self.entry_tb.grid(row=14, column=3, padx=10, pady=5, sticky="w")

        # V点
        self.label_v = ctk.CTkLabel(self, text="V点 (共享点):")
        self.label_v.grid(row=15, column=0, padx=10, pady=5, sticky="w")
        self.entry_v = ctk.CTkEntry(self, width=500)
        self.entry_v.grid(row=15, column=1, columnspan=3, padx=10, pady=5, sticky="w")

        # ZA
        self.label_za = ctk.CTkLabel(self, text="ZA (A的Z值):")
        self.label_za.grid(row=16, column=0, padx=10, pady=5, sticky="w")
        self.entry_za = ctk.CTkEntry(self, width=280)
        self.entry_za.grid(row=16, column=1, padx=10, pady=5, sticky="w")

        # ZB
        self.label_zb = ctk.CTkLabel(self, text="ZB (B的Z值):")
        self.label_zb.grid(row=16, column=2, padx=10, pady=5, sticky="w")
        self.entry_zb = ctk.CTkEntry(self, width=280)
        self.entry_zb.grid(row=16, column=3, padx=10, pady=5, sticky="w")

        # KDF输入
        self.label_kdf_input = ctk.CTkLabel(self, text="KDF输入:")
        self.label_kdf_input.grid(row=17, column=0, padx=10, pady=5, sticky="w")
        self.entry_kdf_input = ctk.CTkEntry(self, width=500)
        self.entry_kdf_input.grid(row=17, column=1, columnspan=3, padx=10, pady=5, sticky="w")

        # 存储密钥对
        self.priv_a = None
        self.pub_a = None
        self.priv_b = None
        self.pub_b = None

    def _generate_keypairs(self):
        """生成长期密钥对"""
        try:
            # 生成 Party A 长期密钥对
            self.priv_a, self.pub_a = generate_sm2_keypair()

            # 生成 Party B 长期密钥对
            self.priv_b, self.pub_b = generate_sm2_keypair()

            # 显示 Party A 密钥
            self.entry_a_priv.delete(0, "end")
            self.entry_a_priv.insert(0, self.priv_a.upper())

            half = len(self.pub_a) // 2
            self.entry_a_pub_x.delete(0, "end")
            self.entry_a_pub_x.insert(0, self.pub_a[:half].upper())
            self.entry_a_pub_y.delete(0, "end")
            self.entry_a_pub_y.insert(0, self.pub_a[half:].upper())

            # 显示 Party B 密钥
            self.entry_b_priv.delete(0, "end")
            self.entry_b_priv.insert(0, self.priv_b.upper())

            half = len(self.pub_b) // 2
            self.entry_b_pub_x.delete(0, "end")
            self.entry_b_pub_x.insert(0, self.pub_b[:half].upper())
            self.entry_b_pub_y.delete(0, "end")
            self.entry_b_pub_y.insert(0, self.pub_b[half:].upper())

            # 清空共享密钥和中间结果
            self.entry_shared.delete(0, "end")
            self.entry_ra.delete(0, "end")
            self.entry_rb.delete(0, "end")
            self.entry_xbar1.delete(0, "end")
            self.entry_xbar2.delete(0, "end")
            self.entry_ta.delete(0, "end")
            self.entry_tb.delete(0, "end")
            self.entry_v.delete(0, "end")
            self.entry_za.delete(0, "end")
            self.entry_zb.delete(0, "end")
            self.entry_kdf_input.delete(0, "end")
            self.entry_a_temp_priv.delete(0, "end")
            self.entry_b_temp_priv.delete(0, "end")

        except Exception as e:
            messagebox.showerror("生成错误", str(e))

    def _key_exchange(self):
        """执行 SM2 密钥交换协议 (GM/T 0003.3-2012)"""
        if self.priv_a is None or self.priv_b is None:
            messagebox.showerror("错误", "请先生成长期密钥对")
            return

        try:
            # 获取 ID
            id_a_hex = self.entry_a_id.get().strip()
            id_b_hex = self.entry_b_id.get().strip()

            if not id_a_hex or not id_b_hex:
                messagebox.showerror("错误", "请输入双方 ID")
                return

            # 验证 16进制格式
            try:
                int(id_a_hex, 16)
                int(id_b_hex, 16)
            except ValueError:
                messagebox.showerror("输入错误", "ID 必须是有效的 16 进制字符串")
                return

            # 获取密钥长度
            klen = int(self.entry_klen.get().strip())
            if klen <= 0:
                messagebox.showerror("错误", "密钥长度必须大于0")
                return

            # 处理临时密钥 - 检查用户是否提供了自定义值
            a_temp_priv = self.entry_a_temp_priv.get().strip()
            b_temp_priv = self.entry_b_temp_priv.get().strip()

            if a_temp_priv and b_temp_priv:
                # 用户提供了临时私钥
                try:
                    int(a_temp_priv, 16)
                    int(b_temp_priv, 16)
                except ValueError:
                    messagebox.showerror("输入错误", "临时私钥必须是有效的 16 进制字符串")
                    return

                if len(a_temp_priv) != 64:
                    messagebox.showerror("输入错误", "A临时私钥必须是 64 个 16 进制字符 (256 位)")
                    return
                if len(b_temp_priv) != 64:
                    messagebox.showerror("输入错误", "B临时私钥必须是 64 个 16 进制字符 (256 位)")
                    return

                r_a_hex = a_temp_priv
                r_b_hex = b_temp_priv
                R_a = point_mul(hex_to_int(a_temp_priv), SM2_G)
                R_b = point_mul(hex_to_int(b_temp_priv), SM2_G)
            else:
                # 生成随机临时密钥对
                r_a_hex, R_a = generate_sm2_keypair()  # A的临时私钥和公钥
                r_b_hex, R_b = generate_sm2_keypair()  # B的临时私钥和公钥

            # A 方计算共享密钥: 使用 r_a 和 R_b
            result_a = sm2_key_exchange_ka(
                self.priv_a, self.pub_a,
                self.priv_b, self.pub_b,
                r_a_hex, R_b,  # A的临时私钥, B的临时公钥
                id_a_hex, id_b_hex,
                klen
            )

            # B 方计算共享密钥: 使用 R_a 和 r_b
            result_b = sm2_key_exchange_kb(
                self.priv_a, self.pub_a,
                self.priv_b, self.pub_b,
                R_a, r_b_hex,  # A的临时公钥, B的临时私钥
                id_a_hex, id_b_hex,
                klen
            )

            # 显示中间过程
            # 临时公钥
            self.entry_ra.delete(0, "end")
            self.entry_ra.insert(0, result_a['R'].upper())
            self.entry_rb.delete(0, "end")
            self.entry_rb.insert(0, result_b['R'].upper())

            # x̄ 值
            self.entry_xbar1.delete(0, "end")
            self.entry_xbar1.insert(0, result_a['x_bar_1'].upper())
            self.entry_xbar2.delete(0, "end")
            self.entry_xbar2.insert(0, result_a['x_bar_2'].upper())

            # t 值
            self.entry_ta.delete(0, "end")
            self.entry_ta.insert(0, result_a['t'].upper())
            self.entry_tb.delete(0, "end")
            self.entry_tb.insert(0, result_b['t'].upper())

            # V 点
            self.entry_v.delete(0, "end")
            self.entry_v.insert(0, result_a['V'].upper())

            # Z 值
            self.entry_za.delete(0, "end")
            self.entry_za.insert(0, result_a['Z_A'].upper())
            self.entry_zb.delete(0, "end")
            self.entry_zb.insert(0, result_a['Z_B'].upper())

            # KDF 输入
            self.entry_kdf_input.delete(0, "end")
            self.entry_kdf_input.insert(0, result_a['kdf_input'].upper())

            # 验证双方共享密钥一致
            if result_a['K'].upper() != result_b['K'].upper():
                messagebox.showwarning("警告", f"双方共享密钥不一致!\nA: {result_a['K']}\nB: {result_b['K']}")
            else:
                self.entry_shared.delete(0, "end")
                self.entry_shared.insert(0, result_a['K'].upper())

        except Exception as e:
            import traceback
            messagebox.showerror("计算错误", f"{str(e)}\n\n{traceback.format_exc()}")
