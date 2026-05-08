"""密码学算法工具 - 主程序"""

import customtkinter as ctk
from tabs.symmetric import SymmetricTab
from tabs.hash_tab import HashTab
from tabs.sm2_kex import SM2KexTab
from tabs.ecdsa import ECDSATab


class CryptoToolApp(ctk.CTk):
    def __init__(self):
        super().__init__()

        # 设置窗口
        self.title("密码学算法工具")
        self.geometry("950x750")
        self.minsize(900, 700)

        # 设置主题
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")

        # 创建 TabView
        self.tab_view = ctk.CTkTabview(self, width=780, height=580)
        self.tab_view.pack(padx=10, pady=10, fill="both", expand=True)

        # 添加 Tab 页
        self.tab_symmetric = self.tab_view.add("对称加密")
        self.tab_hash = self.tab_view.add("Hash")
        self.tab_sm2 = self.tab_view.add("SM2密钥协商")
        self.tab_ecdsa = self.tab_view.add("ECDSA")

        # 创建各 Tab 内容
        self.symmetric_frame = SymmetricTab(self.tab_symmetric)
        self.symmetric_frame.pack(fill="both", expand=True, padx=10, pady=10)

        self.hash_frame = HashTab(self.tab_hash)
        self.hash_frame.pack(fill="both", expand=True, padx=10, pady=10)

        self.sm2_frame = SM2KexTab(self.tab_sm2)
        self.sm2_frame.pack(fill="both", expand=True, padx=10, pady=10)

        self.ecdsa_frame = ECDSATab(self.tab_ecdsa)
        self.ecdsa_frame.pack(fill="both", expand=True, padx=10, pady=10)


def main():
    app = CryptoToolApp()
    app.mainloop()


if __name__ == "__main__":
    main()
