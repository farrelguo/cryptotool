# 密码学算法工具

一个基于 CustomTkinter 的密码学算法 GUI 工具，支持多种对称加密、哈希算法和 SM2 密钥交换。

## 功能特性

### 对称加密 (AES/SM4)
- **算法**: AES-128/192/256, SM4
- **模式**: CTR, GCM, OFB, CBCMAC, CMAC
- GCM 模式支持 AAD 和 Tag 分离显示
- 认证模式 (CBCMAC/CMAC) 单独计算 MAC

### 哈希算法
- SM3 (国密)
- SHA-256, SHA-512, SHA-1, MD5

### SM2 密钥交换 (GM/T 0003.3-2012)
- 完整的国家标准的 SM2 密钥协商协议
- 支持自定义双方 ID (十六进制格式)
- 可指定临时密钥或自动生成
- 显示完整的中间计算过程 (x̄, t, V, Z, KDF)

## 安装依赖

```bash
pip install -r requirements.txt
```

## 运行程序

```bash
python main.py
```

## 项目结构

```
crypto_tool/
├── main.py              # 主程序入口
├── requirements.txt      # Python 依赖
├── tabs/                # 功能标签页
│   ├── symmetric.py     # 对称加密
│   ├── hash_tab.py      # 哈希算法
│   └── sm2_kex.py       # SM2 密钥交换
└── utils/               # 工具函数
    └── hex_utils.py     # 十六进制转换和验证
```

## 使用说明

### SM2 密钥交换
1. 点击"生成长期密钥对"创建双方长期密钥
2. 可选：在"临时密钥"区域输入自定义的临时私钥（64位十六进制）
3. 输入双方 ID（十六进制，默认 ALICE=414C494345, BOB=424F42）
4. 点击"执行密钥交换"
5. 查看中间计算结果和最终共享密钥

### 对称加密
1. 选择算法 (AES/SM4) 和模式
2. 输入密钥、IV/Nonce 和明文（十六进制）
3. GCM 模式可选项：输入 AAD
4. 点击"加密"或"解密"

### 哈希计算
1. 选择哈希算法
2. 输入数据（十六进制）
3. 点击"计算"

## 算法标准

- SM2: GM/T 0003.3-2012
- SM3: GM/T 0004.3-2012
- SM4: GM/T 0002-2012
- AES: NIST FIPS-197
