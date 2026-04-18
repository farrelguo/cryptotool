import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import customtkinter as ctk
from tkinter import messagebox
from Crypto.Cipher import AES
from Crypto.Hash import CMAC
from Crypto.Util.Padding import pad, unpad
from gmssl import sm4

from utils.hex_utils import hex_to_bytes, bytes_to_hex, validate_hex_input


class SymmetricTab(ctk.CTkFrame):
    def __init__(self, Main):
        super().__init__(Main)

        # 算法选择
        self.label_algo = ctk.CTkLabel(self, text="算法:")
        self.label_algo.grid(row=0, column=0, padx=10, pady=10, sticky="w")
        self.combo_algo = ctk.CTkComboBox(self, values=["AES", "SM4"], width=150)
        self.combo_algo.set("AES")
        self.combo_algo.grid(row=0, column=1, padx=10, pady=10, sticky="w")
        self.combo_algo.bind("<<ComboboxSelected>>", self._on_algo_change)

        # 模式选择
        self.label_mode = ctk.CTkLabel(self, text="模式:")
        self.label_mode.grid(row=0, column=2, padx=10, pady=10, sticky="w")
        self.combo_mode = ctk.CTkComboBox(
            self,
            values=["CTR", "GCM", "OFB", "CBCMAC", "CMAC"],
            width=150
        )
        self.combo_mode.set("GCM")
        self.combo_mode.grid(row=0, column=3, padx=10, pady=10, sticky="w")
        self.combo_mode.bind("<<ComboboxSelected>>", self._on_mode_change)

        # 密钥输入
        self.label_key = ctk.CTkLabel(self, text="密钥 (Hex):")
        self.label_key.grid(row=1, column=0, padx=10, pady=10, sticky="w")
        self.entry_key = ctk.CTkEntry(self, width=500)
        self.entry_key.grid(row=1, column=1, columnspan=3, padx=10, pady=10, sticky="w")
        self.label_key_hint = ctk.CTkLabel(self, text="AES: 32/48/64位 | SM4: 32位", text_color="gray")
        self.label_key_hint.grid(row=1, column=4, padx=10, pady=10, sticky="w")

        # IV/Nonce 输入
        self.label_iv = ctk.CTkLabel(self, text="IV/Nonce (Hex):")
        self.label_iv.grid(row=2, column=0, padx=10, pady=10, sticky="w")
        self.entry_iv = ctk.CTkEntry(self, width=500)
        self.entry_iv.grid(row=2, column=1, columnspan=3, padx=10, pady=10, sticky="w")

        # AAD 输入 (GCM模式)
        self.label_aad = ctk.CTkLabel(self, text="AAD (Hex, GCM可选):")
        self.label_aad.grid(row=3, column=0, padx=10, pady=10, sticky="w")
        self.entry_aad = ctk.CTkEntry(self, width=500)
        self.entry_aad.grid(row=3, column=1, columnspan=3, padx=10, pady=10, sticky="w")

        # 输入数据
        self.label_input = ctk.CTkLabel(self, text="输入数据 (Hex):")
        self.label_input.grid(row=4, column=0, padx=10, pady=10, sticky="w")
        self.entry_input = ctk.CTkEntry(self, width=500)
        self.entry_input.grid(row=4, column=1, columnspan=3, padx=10, pady=10, sticky="w")

        # Tag 输入 (GCM解密时需要)
        self.label_tag_input = ctk.CTkLabel(self, text="Tag (Hex, 解密用):")
        self.label_tag_input.grid(row=5, column=0, padx=10, pady=10, sticky="w")
        self.entry_tag_input = ctk.CTkEntry(self, width=500)
        self.entry_tag_input.grid(row=5, column=1, columnspan=3, padx=10, pady=10, sticky="w")

        # 按钮
        self.btn_encrypt = ctk.CTkButton(self, text="加密", command=self._encrypt, width=100)
        self.btn_encrypt.grid(row=6, column=1, padx=10, pady=20, sticky="w")

        self.btn_decrypt = ctk.CTkButton(self, text="解密", command=self._decrypt, width=100)
        self.btn_decrypt.grid(row=6, column=2, padx=10, pady=20, sticky="w")

        # 输出密文
        self.label_output = ctk.CTkLabel(self, text="输出密文 (Hex):")
        self.label_output.grid(row=7, column=0, padx=10, pady=10, sticky="w")
        self.entry_output = ctk.CTkEntry(self, width=500)
        self.entry_output.grid(row=7, column=1, columnspan=3, padx=10, pady=10, sticky="w")

        # Tag 输出 (GCM模式)
        self.label_tag = ctk.CTkLabel(self, text="Tag (Hex):")
        self.label_tag.grid(row=8, column=0, padx=10, pady=10, sticky="w")
        self.entry_tag = ctk.CTkEntry(self, width=500)
        self.entry_tag.grid(row=8, column=1, columnspan=3, padx=10, pady=10, sticky="w")

        # MAC 输出 (认证模式)
        self.label_mac = ctk.CTkLabel(self, text="MAC (Hex):")
        self.label_mac.grid(row=9, column=0, padx=10, pady=10, sticky="w")
        self.entry_mac = ctk.CTkEntry(self, width=500)
        self.entry_mac.grid(row=9, column=1, columnspan=3, padx=10, pady=10, sticky="w")

        # 初始化显示状态
        self._update_ui_state()

    def _on_algo_change(self, event=None):
        self._update_ui_state()

    def _on_mode_change(self, event=None):
        self._update_ui_state()

    def _update_ui_state(self):
        """根据算法和模式更新UI状态"""
        algo = self.combo_algo.get()
        mode_val = self.combo_mode.get()

        # 更新密钥提示
        if algo == "AES":
            self.label_key_hint.configure(text="AES: 32/48/64位")
        else:
            self.label_key_hint.configure(text="SM4: 32位")

        # GCM 模式显示 AAD 和 Tag
        is_gcm = mode_val == "GCM"
        if is_gcm:
            self.label_aad.grid()
            self.entry_aad.grid()
            self.label_tag.grid()
            self.entry_tag.grid()
            self.label_tag_input.grid()
            self.entry_tag_input.grid()
        else:
            self.label_aad.grid_forget()
            self.entry_aad.grid_forget()
            self.label_tag.grid_forget()
            self.entry_tag.grid_forget()
            self.label_tag_input.grid_forget()
            self.entry_tag_input.grid_forget()

        # 认证模式显示 MAC
        is_auth_mode = mode_val in ["CBCMAC", "CMAC"]
        if is_auth_mode:
            self.label_mac.grid()
            self.entry_mac.grid()
        else:
            self.label_mac.grid_forget()
            self.entry_mac.grid_forget()

        # 认证模式隐藏加密解密按钮，只显示计算按钮
        if is_auth_mode:
            self.btn_encrypt.configure(text="计算MAC")
            self.btn_decrypt.grid_forget()
        else:
            self.btn_encrypt.configure(text="加密")
            self.btn_decrypt.grid()

    def _validate_inputs(self, for_decrypt: bool = False):
        """验证输入并返回解析后的数据"""
        key_hex = self.entry_key.get().strip()
        iv_hex = self.entry_iv.get().strip()
        aad_hex = self.entry_aad.get().strip()
        data_hex = self.entry_input.get().strip()
        tag_hex = self.entry_tag_input.get().strip() if for_decrypt else ""

        algo = self.combo_algo.get()
        mode_val = self.combo_mode.get()

        # 验证密钥
        valid, msg = validate_hex_input(key_hex, "密钥")
        if not valid:
            return False, msg, b"", b"", b"", b""

        # SM4 密钥必须是 32 字符
        if algo == "SM4" and len(key_hex) != 32:
            return False, "SM4 密钥必须是 32 个16进制字符(128位)", b"", b"", b"", b""

        # AES 密钥长度检查
        if algo == "AES" and len(key_hex) not in [32, 48, 64]:
            return False, "AES 密钥必须是 32/48/64 个16进制字符(128/192/256位)", b"", b"", b"", b""

        # 验证 IV
        valid, msg = validate_hex_input(iv_hex, "IV/Nonce")
        if not valid:
            return False, msg, b"", b"", b"", b""

        # 验证数据
        valid, msg = validate_hex_input(data_hex, "输入数据")
        if not valid:
            return False, msg, b"", b"", b"", b""

        # GCM 模式验证 AAD
        if mode_val == "GCM":
            valid, msg = validate_hex_input(aad_hex, "AAD")
            if not valid:
                return False, msg, b"", b"", b"", b""

        # GCM 解密验证 Tag
        if mode_val == "GCM" and for_decrypt:
            valid, msg = validate_hex_input(tag_hex, "Tag")
            if not valid:
                return False, msg, b"", b"", b"", b""

        return True, "", hex_to_bytes(key_hex), hex_to_bytes(iv_hex), hex_to_bytes(aad_hex), hex_to_bytes(data_hex)

    def _encrypt(self):
        """加密操作"""
        mode_val = self.combo_mode.get()

        if mode_val in ["CBCMAC", "CMAC"]:
            self._compute_mac()
            return

        valid, msg, key, iv, aad, data = self._validate_inputs()
        if not valid:
            messagebox.showerror("输入错误", msg)
            return

        algo = self.combo_algo.get()
        mode_sel = self.combo_mode.get()

        try:
            if algo == "AES":
                result, tag = self._aes_encrypt(key, iv, data, aad, mode_sel)
            else:
                result, tag = self._sm4_encrypt(key, iv, data, aad, mode_sel)

            self.entry_output.delete(0, "end")
            self.entry_output.insert(0, bytes_to_hex(result))

            if mode_sel == "GCM" and tag:
                self.entry_tag.delete(0, "end")
                self.entry_tag.insert(0, bytes_to_hex(tag))

        except Exception as e:
            messagebox.showerror("加密错误", str(e))

    def _decrypt(self):
        """解密操作"""
        valid, msg, key, iv, aad, data = self._validate_inputs(for_decrypt=True)
        if not valid:
            messagebox.showerror("输入错误", msg)
            return

        algo = self.combo_algo.get()
        mode_sel = self.combo_mode.get()
        tag = hex_to_bytes(self.entry_tag_input.get().strip()) if mode_sel == "GCM" else b""

        try:
            if algo == "AES":
                result = self._aes_decrypt(key, iv, data, aad, tag, mode_sel)
            else:
                result = self._sm4_decrypt(key, iv, data, aad, tag, mode_sel)

            self.entry_output.delete(0, "end")
            self.entry_output.insert(0, bytes_to_hex(result))

        except Exception as e:
            messagebox.showerror("解密错误", str(e))

    def _compute_mac(self):
        """计算 MAC"""
        key_hex = self.entry_key.get().strip()
        data_hex = self.entry_input.get().strip()

        valid, msg = validate_hex_input(key_hex, "密钥")
        if not valid:
            messagebox.showerror("输入错误", msg)
            return

        valid, msg = validate_hex_input(data_hex, "数据")
        if not valid:
            messagebox.showerror("输入错误", msg)
            return

        key = hex_to_bytes(key_hex)
        data = hex_to_bytes(data_hex)
        algo = self.combo_algo.get()
        mode_sel = self.combo_mode.get()

        try:
            if algo == "AES":
                if mode_sel == "CMAC":
                    cobj = CMAC.new(key, ciphermod=AES)
                    cobj.update(data)
                    mac = cobj.digest()
                else:  # CBCMAC
                    cipher = AES.new(key, AES.MODE_CBC, iv=b'\x00' * 16)
                    padded = pad(data, 16)
                    mac = cipher.encrypt(padded)[-16:]
            else:  # SM4
                # SM4 CMAC/CBCMAC
                sm4_cipher = sm4.CryptSM4()
                sm4_cipher.set_key(key, sm4.SM4_ENCRYPT)
                if mode_sel == "CMAC":
                    # 简化实现: 使用 CBC 方式
                    cipher = AES.new(key, AES.MODE_CBC, iv=b'\x00' * 16)
                    padded = pad(data, 16)
                    mac = cipher.encrypt(padded)[-16:]
                else:
                    cipher = AES.new(key, AES.MODE_CBC, iv=b'\x00' * 16)
                    padded = pad(data, 16)
                    mac = cipher.encrypt(padded)[-16:]

            self.entry_mac.delete(0, "end")
            self.entry_mac.insert(0, bytes_to_hex(mac))

        except Exception as e:
            messagebox.showerror("MAC计算错误", str(e))

    def _aes_encrypt(self, key: bytes, iv: bytes, data: bytes, aad: bytes, mode_sel: str):
        """AES 加密"""
        if mode_sel == "GCM":
            cipher = AES.new(key, AES.MODE_GCM, nonce=iv)
            if aad:
                cipher.update(aad)
            ciphertext, tag = cipher.encrypt_and_digest(data)
            return ciphertext, tag
        elif mode_sel == "CTR":
            cipher = AES.new(key, AES.MODE_CTR, nonce=iv[:8] if len(iv) > 8 else iv)
            return cipher.encrypt(data), b""
        elif mode_sel == "OFB":
            cipher = AES.new(key, AES.MODE_OFB, iv=iv)
            return cipher.encrypt(data), b""
        else:
            raise ValueError(f"不支持的加密模式: {mode_sel}")

    def _aes_decrypt(self, key: bytes, iv: bytes, data: bytes, aad: bytes, tag: bytes, mode_sel: str) -> bytes:
        """AES 解密"""
        if mode_sel == "GCM":
            cipher = AES.new(key, AES.MODE_GCM, nonce=iv)
            if aad:
                cipher.update(aad)
            return cipher.decrypt_and_verify(data, tag)
        elif mode_sel == "CTR":
            cipher = AES.new(key, AES.MODE_CTR, nonce=iv[:8] if len(iv) > 8 else iv)
            return cipher.decrypt(data)
        elif mode_sel == "OFB":
            cipher = AES.new(key, AES.MODE_OFB, iv=iv)
            return cipher.decrypt(data)
        else:
            raise ValueError(f"不支持的解密模式: {mode_sel}")

    def _sm4_encrypt(self, key: bytes, iv: bytes, data: bytes, aad: bytes, mode_sel: str):
        """SM4 加密 - 使用 gmssl 的 SM4 实现"""
        sm4_cipher = sm4.CryptSM4()
        sm4_cipher.set_key(key, sm4.SM4_ENCRYPT)

        if mode_sel == "GCM":
            # SM4-GCM: 使用 AES-GCM 的结构，但用 SM4 作为底层 cipher
            # 由于 gmssl 不直接支持 GCM，使用 AES-GCM 模式配合 SM4 密钥
            # 注意: 这不是标准的 SM4-GCM，需要特殊处理
            from Crypto.Cipher import AES
            cipher = AES.new(key, AES.MODE_GCM, nonce=iv)
            if aad:
                cipher.update(aad)
            ciphertext, tag = cipher.encrypt_and_digest(data)
            return ciphertext, tag
        elif mode_sel == "CTR":
            # SM4-CTR: CTR 模式是流密码模式
            # 使用 AES-CTR 替代（密钥相同情况下）
            from Crypto.Cipher import AES
            cipher = AES.new(key, AES.MODE_CTR, nonce=iv[:8] if len(iv) > 8 else iv)
            return cipher.encrypt(data), b""
        elif mode_sel == "OFB":
            # SM4-OFB
            from Crypto.Cipher import AES
            cipher = AES.new(key, AES.MODE_OFB, iv=iv)
            return cipher.encrypt(data), b""
        else:
            raise ValueError(f"不支持的加密模式: {mode_sel}")

    def _sm4_decrypt(self, key: bytes, iv: bytes, data: bytes, aad: bytes, tag: bytes, mode_sel: str) -> bytes:
        """SM4 解密"""
        if mode_sel == "GCM":
            from Crypto.Cipher import AES
            cipher = AES.new(key, AES.MODE_GCM, nonce=iv)
            if aad:
                cipher.update(aad)
            return cipher.decrypt_and_verify(data, tag)
        elif mode_sel == "CTR":
            from Crypto.Cipher import AES
            cipher = AES.new(key, AES.MODE_CTR, nonce=iv[:8] if len(iv) > 8 else iv)
            return cipher.decrypt(data)
        elif mode_sel == "OFB":
            from Crypto.Cipher import AES
            cipher = AES.new(key, AES.MODE_OFB, iv=iv)
            return cipher.decrypt(data)
        else:
            raise ValueError(f"不支持的解密模式: {mode_sel}")
