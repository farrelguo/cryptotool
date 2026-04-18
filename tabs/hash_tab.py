"""Hash 算法 Tab"""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import customtkinter as ctk
from tkinter import messagebox
import hashlib

try:
    from gmssl import sm3
    HAS_GMSSL = True
except ImportError:
    HAS_GMSSL = False

from utils.hex_utils import hex_to_bytes, bytes_to_hex, validate_hex_input


class HashTab(ctk.CTkFrame):
    def __init__(self, Main):
        super().__init__(Main)

        # 算法选择
        self.label_algo = ctk.CTkLabel(self, text="算法:")
        self.label_algo.grid(row=0, column=0, padx=10, pady=10, sticky="w")
        self.combo_algo = ctk.CTkComboBox(
            self,
            values=["SM3", "SHA-256", "SHA-512", "SHA-1", "MD5"],
            width=150
        )
        self.combo_algo.set("SM3")
        self.combo_algo.grid(row=0, column=1, padx=10, pady=10, sticky="w")

        # 输入数据
        self.label_input = ctk.CTkLabel(self, text="输入数据 (Hex):")
        self.label_input.grid(row=1, column=0, padx=10, pady=10, sticky="w")
        self.entry_input = ctk.CTkEntry(self, width=500)
        self.entry_input.grid(row=1, column=1, columnspan=2, padx=10, pady=10, sticky="w")

        # 计算按钮
        self.btn_calc = ctk.CTkButton(self, text="计算", command=self._calculate, width=100)
        self.btn_calc.grid(row=2, column=1, padx=10, pady=20, sticky="w")

        # 输出
        self.label_output = ctk.CTkLabel(self, text="输出 (Hex):")
        self.label_output.grid(row=3, column=0, padx=10, pady=10, sticky="w")
        self.entry_output = ctk.CTkEntry(self, width=500)
        self.entry_output.grid(row=3, column=1, columnspan=2, padx=10, pady=10, sticky="w")

        # 复制按钮
        self.btn_copy = ctk.CTkButton(self, text="复制", command=self._copy_output, width=60)
        self.btn_copy.grid(row=3, column=3, padx=10, pady=10, sticky="w")

    def _calculate(self):
        """计算哈希值"""
        data_hex = self.entry_input.get().strip()

        # 验证输入
        valid, msg = validate_hex_input(data_hex, "输入数据")
        if not valid:
            messagebox.showerror("输入错误", msg)
            return

        algo = self.combo_algo.get()
        data = hex_to_bytes(data_hex)

        try:
            if algo == "SM3":
                if not HAS_GMSSL:
                    messagebox.showerror("错误", "gmssl 库未安装，无法使用 SM3 算法")
                    return
                # gmssl sm3 需要 list 输入，返回 hex 字符串
                result_hex = sm3.sm3_hash(list(data))
                self.entry_output.delete(0, "end")
                self.entry_output.insert(0, result_hex.upper())
                return
            elif algo == "MD5":
                result = hashlib.md5(data).digest()
            elif algo == "SHA-1":
                result = hashlib.sha1(data).digest()
            elif algo == "SHA-256":
                result = hashlib.sha256(data).digest()
            elif algo == "SHA-512":
                result = hashlib.sha512(data).digest()
            else:
                raise ValueError(f"不支持的算法: {algo}")

            self.entry_output.delete(0, "end")
            self.entry_output.insert(0, bytes_to_hex(result))

        except Exception as e:
            messagebox.showerror("计算错误", str(e))

    def _copy_output(self):
        """复制输出到剪贴板"""
        output = self.entry_output.get()
        if output:
            self.clipboard_clear()
            self.clipboard_append(output)
            messagebox.showinfo("成功", "已复制到剪贴板")
