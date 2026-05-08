"""ECDSA Tab - 支持 P-256, P-384, P-521 曲线"""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import customtkinter as ctk
from tkinter import messagebox

from Crypto.PublicKey import ECC
from Crypto.Signature import DSS
from Crypto.Hash import SHA256, SHA384, SHA512

from utils.hex_utils import hex_to_bytes, bytes_to_hex, validate_hex_input

# 曲线 → Crypto.Hash 类 映射
CURVE_HASH_MAP = {
    "P-256": SHA256,
    "P-384": SHA384,
    "P-521": SHA512,
}

# 曲线 → hash 显示名
CURVE_HASH_NAME = {
    "P-256": "SHA-256",
    "P-384": "SHA-384",
    "P-521": "SHA-512",
}

# 曲线 → 私钥 hex 长度 (字节*2)
CURVE_KEY_LEN = {
    "P-256": 64,   # 32 字节
    "P-384": 96,   # 48 字节
    "P-521": 132,  # 66 字节
}


class _HashWrapper:
    """包装手动输入的 hash bytes，使其具有 .oid 和 .digest() 接口"""
    def __init__(self, hash_bytes: bytes, hash_class):
        self._digest = hash_bytes
        self.oid = hash_class.new().oid

    def digest(self):
        return self._digest


def ecc_curve_name(curve: str) -> str:
    """将 GUI 曲线名映射到 pycryptodome 曲线名"""
    return curve  # P-256, P-384, P-521 直接对应


def generate_ecdsa_keypair(curve_str: str) -> tuple[str, str, str, str]:
    """
    生成 ECDSA 密钥对
    返回: (私钥 hex, 公钥 X hex, 公钥 Y hex, 曲线名)
    """
    key = ECC.generate(curve=ecc_curve_name(curve_str))

    # 导出私钥 DER → hex
    priv_der = key.export_key(format="DER")
    priv_hex = priv_der.hex().upper()

    # 公钥坐标
    pub_x = format(int(key.pointQ.x), "x").upper()
    pub_y = format(int(key.pointQ.y), "x").upper()

    return priv_hex, pub_x, pub_y, curve_str


def _get_hash_obj(curve_str: str, message_hex: str):
    """创建并返回已 update 消息的 Crypto.Hash 对象"""
    hash_cls = CURVE_HASH_MAP[curve_str]
    h = hash_cls.new()
    h.update(bytes.fromhex(message_hex))
    return h


def ecdsa_sign(message_hex: str, priv_key_hex: str, curve_str: str,
               hash_hex: str = None) -> str:
    """
    ECDSA 签名
    如果 hash_hex 提供则跳过 hash 步骤直接签名 hash
    """
    # 重建私钥
    priv_der = bytes.fromhex(priv_key_hex)
    key = ECC.import_key(priv_der)

    if hash_hex:
        hash_cls = CURVE_HASH_MAP[curve_str]
        msg_hash = _HashWrapper(bytes.fromhex(hash_hex), hash_cls)
    else:
        h = _get_hash_obj(curve_str, message_hex)
        # DSS.sign 要求传入 hash 对象（含 .oid 属性）
        msg_hash = h

    # 签名
    signer = DSS.new(key, "fips-186-3", encoding="binary")
    signature = signer.sign(msg_hash)

    return signature.hex().upper()


def ecdsa_verify(message_hex: str, signature_hex: str, pub_x_hex: str,
                 pub_y_hex: str, curve_str: str, hash_hex: str = None) -> bool:
    """
    ECDSA 验签
    返回 True/False
    """
    # 重建公钥
    x = int(pub_x_hex, 16)
    y = int(pub_y_hex, 16)
    pub_key = ECC.construct(curve=ecc_curve_name(curve_str), point_x=x, point_y=y)

    if hash_hex:
        hash_cls = CURVE_HASH_MAP[curve_str]
        msg_hash = _HashWrapper(bytes.fromhex(hash_hex), hash_cls)
    else:
        h = _get_hash_obj(curve_str, message_hex)
        msg_hash = h

    signature = bytes.fromhex(signature_hex)

    try:
        verifier = DSS.new(pub_key, "fips-186-3", encoding="binary")
        verifier.verify(msg_hash, signature)
        return True
    except (ValueError, TypeError):
        return False


class ECDSATab(ctk.CTkFrame):
    def __init__(self, Main):
        super().__init__(Main)

        # 曲线选择
        self.label_curve = ctk.CTkLabel(self, text="曲线:")
        self.label_curve.grid(row=0, column=0, padx=10, pady=10, sticky="w")
        self.combo_curve = ctk.CTkComboBox(self, values=["P-256", "P-384", "P-521"], width=150)
        self.combo_curve.set("P-256")
        self.combo_curve.grid(row=0, column=1, padx=10, pady=10, sticky="w")
        self.combo_curve.bind("<<ComboboxSelected>>", self._on_curve_change)

        # Hash 算法显示
        self.label_hash = ctk.CTkLabel(self, text="Hash 算法:")
        self.label_hash.grid(row=0, column=2, padx=10, pady=10, sticky="w")
        self.entry_hash_algo = ctk.CTkEntry(self, width=150, state="readonly")
        self.entry_hash_algo.grid(row=0, column=3, padx=10, pady=10, sticky="w")
        self._update_hash_algo()

        # 生成密钥对按钮
        self.btn_generate = ctk.CTkButton(self, text="生成密钥对", command=self._generate_keypair, width=120)
        self.btn_generate.grid(row=1, column=0, padx=10, pady=10)

        # 私钥
        self.label_priv = ctk.CTkLabel(self, text="私钥 (Hex):")
        self.label_priv.grid(row=2, column=0, padx=10, pady=5, sticky="w")
        self.entry_priv = ctk.CTkEntry(self, width=400)
        self.entry_priv.grid(row=2, column=1, columnspan=3, padx=10, pady=5, sticky="w")

        # 公钥 X
        self.label_pub_x = ctk.CTkLabel(self, text="公钥 X (Hex):")
        self.label_pub_x.grid(row=3, column=0, padx=10, pady=5, sticky="w")
        self.entry_pub_x = ctk.CTkEntry(self, width=400)
        self.entry_pub_x.grid(row=3, column=1, columnspan=3, padx=10, pady=5, sticky="w")

        # 公钥 Y
        self.label_pub_y = ctk.CTkLabel(self, text="公钥 Y (Hex):")
        self.label_pub_y.grid(row=4, column=0, padx=10, pady=5, sticky="w")
        self.entry_pub_y = ctk.CTkEntry(self, width=400)
        self.entry_pub_y.grid(row=4, column=1, columnspan=3, padx=10, pady=5, sticky="w")

        # 分隔线
        self.label_sep = ctk.CTkLabel(self, text="──────────────── 签名 / 验证 ────────────────", font=("", 12, "bold"))
        self.label_sep.grid(row=5, column=0, columnspan=4, padx=10, pady=15)

        # 消息输入
        self.label_msg = ctk.CTkLabel(self, text="消息 (Hex):")
        self.label_msg.grid(row=6, column=0, padx=10, pady=5, sticky="w")
        self.entry_msg = ctk.CTkEntry(self, width=400)
        self.entry_msg.grid(row=6, column=1, columnspan=3, padx=10, pady=5, sticky="w")

        # 手动输入 hash 选项
        self.use_manual_hash = ctk.BooleanVar(value=False)
        self.check_manual_hash = ctk.CTkCheckBox(self, text="手动输入 Hash", variable=self.use_manual_hash,
                                                  command=self._on_manual_hash_toggle)
        self.check_manual_hash.grid(row=7, column=0, padx=10, pady=5, sticky="w")

        self.entry_hash = ctk.CTkEntry(self, width=400, state="disabled")
        self.entry_hash.grid(row=7, column=1, columnspan=3, padx=10, pady=5, sticky="w")
        self.entry_hash.bind("<KeyRelease>", self._on_hash_input)

        # 签名结果
        self.label_sig = ctk.CTkLabel(self, text="签名 (Hex):")
        self.label_sig.grid(row=8, column=0, padx=10, pady=5, sticky="w")
        self.entry_sig = ctk.CTkEntry(self, width=400)
        self.entry_sig.grid(row=8, column=1, columnspan=3, padx=10, pady=5, sticky="w")

        # 按钮行
        self.btn_sign = ctk.CTkButton(self, text="签名", command=self._sign, width=120)
        self.btn_sign.grid(row=9, column=0, padx=10, pady=15)

        self.btn_verify = ctk.CTkButton(self, text="验证", command=self._verify, width=120)
        self.btn_verify.grid(row=9, column=1, padx=10, pady=15, sticky="w")

        self.btn_clear = ctk.CTkButton(self, text="清空", command=self._clear, width=120)
        self.btn_clear.grid(row=9, column=3, padx=10, pady=15, sticky="e")

    def _update_hash_algo(self):
        curve = self.combo_curve.get()
        algo = CURVE_HASH_NAME[curve]
        self.entry_hash_algo.configure(state="normal")
        self.entry_hash_algo.delete(0, "end")
        self.entry_hash_algo.insert(0, algo)
        self.entry_hash_algo.configure(state="readonly")

    def _on_curve_change(self, event=None):
        self._update_hash_algo()

    def _on_manual_hash_toggle(self):
        if self.use_manual_hash.get():
            self.entry_hash.configure(state="normal")
            self.entry_hash.configure(fg_color=("#ffffff", "#333333"))
        else:
            self.entry_hash.configure(state="disabled")
            self.entry_hash.configure(fg_color=("#e0e0e0", "#222222"))
            self.entry_hash.delete(0, "end")

    def _on_hash_input(self, event=None):
        """手动输入 hash 时实时更新长度显示(可选)"""
        pass

    def _get_curve_and_validate(self) -> str | None:
        """获取曲线名并验证密钥长度"""
        curve = self.combo_curve.get()
        key_len = CURVE_KEY_LEN[curve]

        priv_hex = self.entry_priv.get().strip()
        if priv_hex:
            priv_len = len(priv_hex.replace(" ", ""))
            if priv_len != key_len and priv_len != key_len + 2:
                # 尝试导入 DER 格式
                pass

        return curve

    def _generate_keypair(self):
        try:
            curve = self.combo_curve.get()
            priv_hex, pub_x, pub_y, _ = generate_ecdsa_keypair(curve)

            self.entry_priv.delete(0, "end")
            self.entry_priv.insert(0, priv_hex)

            self.entry_pub_x.delete(0, "end")
            self.entry_pub_x.insert(0, pub_x)

            self.entry_pub_y.delete(0, "end")
            self.entry_pub_y.insert(0, pub_y)

        except Exception as e:
            messagebox.showerror("错误", f"密钥生成失败: {e}")

    def _sign(self):
        try:
            curve = self.combo_curve.get()
            priv_hex = self.entry_priv.get().strip()
            msg_hex = self.entry_msg.get().strip()

            if not priv_hex:
                messagebox.showerror("错误", "请输入或生成私钥")
                return
            if not msg_hex and not self.use_manual_hash.get():
                messagebox.showerror("错误", "请输入消息 (Hex)")
                return

            valid, err = validate_hex_input(msg_hex, "消息")
            if not valid:
                messagebox.showerror("输入错误", err)
                return

            hash_hex = None
            if self.use_manual_hash.get():
                hash_hex = self.entry_hash.get().strip()
                if not hash_hex:
                    messagebox.showerror("错误", "请输入 Hash (Hex)")
                    return
                valid, err = validate_hex_input(hash_hex, "Hash")
                if not valid:
                    messagebox.showerror("输入错误", err)
                    return

            sig_hex = ecdsa_sign(msg_hex, priv_hex, curve, hash_hex)

            self.entry_sig.delete(0, "end")
            self.entry_sig.insert(0, sig_hex)

        except Exception as e:
            messagebox.showerror("签名错误", str(e))

    def _verify(self):
        try:
            curve = self.combo_curve.get()
            pub_x = self.entry_pub_x.get().strip()
            pub_y = self.entry_pub_y.get().strip()
            msg_hex = self.entry_msg.get().strip()
            sig_hex = self.entry_sig.get().strip()

            if not pub_x or not pub_y:
                messagebox.showerror("错误", "请输入公钥 X/Y")
                return
            if not msg_hex and not self.use_manual_hash.get():
                messagebox.showerror("错误", "请输入消息 (Hex)")
                return
            if not sig_hex:
                messagebox.showerror("错误", "请输入签名 (Hex)")
                return

            valid, err = validate_hex_input(msg_hex, "消息")
            if not valid:
                messagebox.showerror("输入错误", err)
                return
            valid, err = validate_hex_input(sig_hex, "签名")
            if not valid:
                messagebox.showerror("输入错误", err)
                return
            valid, err = validate_hex_input(pub_x, "公钥 X")
            if not valid:
                messagebox.showerror("输入错误", err)
                return
            valid, err = validate_hex_input(pub_y, "公钥 Y")
            if not valid:
                messagebox.showerror("输入错误", err)
                return

            hash_hex = None
            if self.use_manual_hash.get():
                hash_hex = self.entry_hash.get().strip()
                if not hash_hex:
                    messagebox.showerror("错误", "请输入 Hash (Hex)")
                    return

            result = ecdsa_verify(msg_hex, sig_hex, pub_x, pub_y, curve, hash_hex)

            if result:
                messagebox.showinfo("验证结果", "验证成功 ✓")
            else:
                messagebox.showerror("验证结果", "验证失败 ✗")

        except Exception as e:
            messagebox.showerror("验证错误", str(e))

    def _clear(self):
        self.entry_priv.delete(0, "end")
        self.entry_pub_x.delete(0, "end")
        self.entry_pub_y.delete(0, "end")
        self.entry_msg.delete(0, "end")
        self.entry_sig.delete(0, "end")
        if self.use_manual_hash.get():
            self.entry_hash.delete(0, "end")
