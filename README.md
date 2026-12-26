# blackbox-node-bridge

**5 分钟把你的私有算法接入正交组合生态——源码与权重 100% 留在你自己的硬盘，绝不上传！**

Zero-dependency pure-Python RFC 8032 Ed25519 local gateway & white-box verifier CLI.

## 为什么创作者敢接入？
1. **代码永不离境**：你的算法只跑在你自己的电脑/私有云上，对外只暴露签名的黑盒输出与公开 I/O 契约。
2. **开源白盒裁判**：上线前在本地直接跑开源裁判测出分数与相对基线的**边际增益（Marginal Gain）**，按真实贡献而非调用次数分润。
3. **独立离线查账**：自带 `verify-chain` 命令，任何人都可以把平台公开战报链拉回本地独立验证 SHA-256 哈希链与 Merkle 根，防暗箱改账。

## 5 分钟上手（3 个跨领域开箱即用示范）

```bash
# 1. 在本地生成 Ed25519 密钥对（私钥仅保存在本地）
python -m blackbox_node_bridge.cli init-key --out ./my_node_key.json

# 2. 用内置示范黑盒在本地跑开源白盒裁判 + 预估边际增益
python -m blackbox_node_bridge.cli bench --example dev_slim
python -m blackbox_node_bridge.cli bench --example optics_jade
python -m blackbox_node_bridge.cli bench --example gpu_finops

# 3. 生成带 Ed25519 签名的注册载荷（直接 POST 到 /v1/exchange/nodes/register，不传源码）
python -m blackbox_node_bridge.cli sign-register --key ./my_node_key.json --example dev_slim --creator alice_dev --endpoint https://node.example.com/invoke

# 4. 启动仅监听 127.0.0.1 的本地签章黑盒微服务
python -m blackbox_node_bridge.cli serve --key ./my_node_key.json --example dev_slim --port 8765
```
---

## Hosted Zero-Login MCP, Base Mainnet x402 & PhysMat Lab Commercial Suite

- **Remote MCP Gateway (Zero Login Free Tier)**: `https://api.physmatlab.com/mcp` — [Live Sandbox & Setup](https://physmatlab.com/mcp.html?utm_source=github&utm_medium=readme&utm_campaign=blackbox-node-bridge)
- **Official Base Mainnet x402 Signal Mesh**: [`https://api.physmatlab.com/.well-known/x402.json`](https://api.physmatlab.com/.well-known/x402.json) (PayAI gasless EIP-3009 USDC, `.05–.25/call` + 5 free live samples)
- **Commercial Licensing & Custom Pipelines**: [Pricing ($19–,500)](https://physmatlab.com/pricing.html?utm_source=github&utm_medium=readme&utm_campaign=blackbox-node-bridge) · [Enterprise NDA & 4-Modality Data](https://physmatlab.com/enterprise.html?utm_source=github&utm_medium=readme&utm_campaign=blackbox-node-bridge)