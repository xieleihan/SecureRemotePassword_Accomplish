# SecureRemotePassword_Accomplish

## 一、SRP 是什么
**SRP（Secure Remote Password protocol）安全远程密码协议**
是一种基于**挑战–应答机制**的安全认证协议，用于实现**无明文密码传输、抗重放攻击、抗中间人攻击**的登录系统。

它的核心目标是：

> 用户和服务器在不泄露密码、不事先共享密钥的情况下，安全地验证身份并生成一个共享的会话密钥。

## 二、SRP 的基本思想

传统登录：

> 前端把明文密码传给服务器 → 服务器校验 → 风险：密码泄露、重放攻击、被抓包。

SRP 登录：

> 前端永远不发密码。
> 而是用密码“算出一堆数学值”参与握手，最终双方算出相同的密钥。
> 攻击者即使拦截数据，也无法倒推出密码。

协议示意图
```mathematica
┌──────────────┐                 ┌──────────────┐
│   前端（客户端） │                 │   服务器（Server） │
└──────┬───────┘                 └──────┬───────┘
       │ 注册：计算 v = g^H(s,P) mod N        │
       │─────────────────────────────────────▶│ 保存 s, v
       │ 登录：A = g^a mod N                  │
       │─────────────────────────────────────▶│ 生成 B = k*v + g^b
       │◀─────────────────────────────────────│ 返回 s, B
       │ 计算 S_client = (B - k*g^x)^(a+ux)   │
       │ 计算 K_client = H(S_client)          │
       │ 发送 M1 = H(A,B,K)                   │
       │─────────────────────────────────────▶│ 验证 K_server = H(S_server)
       │◀─────────────────────────────────────│ 返回 M2 验证成功

```

## 三、协议流程（前后端交互）

假设用户 `I` 的用户名为 `user`，密码为 `P`。

###  注册阶段

> 这一阶段只发生一次（前端生成验证参数）。

1. 前端随机生成一个盐 `s`
2. 计算 `x = H(s, P)`（哈希盐 + 密码）
3. 计算 `v = g^x mod N`（称为**验证器**，Verifier）
4. 前端把 `(I, s, v)` 发送给服务器

> 服务器保存 `s` 和 `v`，而不保存用户密码。
>  即使服务器泄露，也无法反推出密码。

------

### 登录阶段

> 前端与服务器进行一次加密握手：

#### 步骤 1：前端发起登录请求

- 前端生成随机数 `a`，计算 `A = g^a mod N`
- 把 `(I, A)` 发给服务器。

#### 步骤 2：服务器回应挑战

- 服务器查到用户的 `(s, v)`。
- 随机生成 `b`，计算 `B = k*v + g^b mod N`
- 返回 `(s, B)` 给前端。

#### 步骤 3：前端计算会话密钥

前端收到 `(s, B)` 后，计算：

```
u = H(A, B)
x = H(s, P)
S_client = (B - k * g^x)^(a + u * x) mod N
K_client = H(S_client)
```

#### 步骤 4：服务器计算会话密钥

服务器用相同方式计算：

```
u = H(A, B)
S_server = (A * v^u)^b mod N
K_server = H(S_server)
```

> 由于数学性质，两者得到的 `S_client` 与 `S_server` 是相同的。
>  即双方获得相同的会话密钥 `K`。

------

### 步骤 5：相互验证

为了防止中间人攻击，双方再进行一次**认证验证**：

- 客户端发送 `M1 = H(A, B, K)` 给服务器；
- 服务器验证无误后返回 `M2 = H(A, M1, K)`；
- 双方确认身份验证成功。

## 四、前端参与的部分（重点）

前端主要负责：

| 阶段     | 前端操作                             | 说明                   |
| -------- | ------------------------------------ | ---------------------- |
| 注册     | 计算 `x = H(s, P)`、`v = g^x mod N`  | 避免密码明文传输       |
| 登录     | 生成随机数 `a`，计算 `A = g^a mod N` | 发起握手               |
| 登录验证 | 接收 `(s, B)`，计算共享密钥 `K`      | 得到与服务器相同的密钥 |
| 最后     | 发送 `M1 = H(A, B, K)`               | 完成认证验证           |

密码 `P` **从未直接发送**，所有数据都是数学结果。

## Test

```typescript
describe('SRP Protocol Integration Test', () => {
    const username = 'testuser';
    const password = 'mySecurePassword123!';

    test('完整注册 → 登录流程应成功', async () => {
        // 注册阶段：生成 salt 和 verifier 发给后端
        const { salt, verifier } = await returnVerifierAndSalt(password);
        console.log("注册阶段 - 盐:", salt, "验证器:", verifier);

        // 生成随机的客户端临时密钥 a 和 A
        const { a, A } = await generateClientEphemeral();
        console.log("客户端临时私钥 a:", a, "临时公钥 A:", A);

        // 服务端响应了
        const server = await mockServerLogin(salt, verifier, A);
        console.log("服务端响应:", server);

        // 计算会话密钥还有M1
        const { K: clientK } = await computeClientSessionKey(salt, server.B, A, a, password);
        const clientM1 = await computeM1(username, salt, A, server.B, clientK);
        console.log("客户端计算的会话密钥 K:", clientK, "M1:", clientM1);

        // 验证M1
        expect(clientM1).toBe(server.M1);

        // 验证M2
        const isValidM2 = await verifyM2(A, clientM1, clientK, server.M2);
        console.log("M2 验证结果:", isValidM2);

        expect(isValidM2).toBe(true);
    }, 20000); // 增加超时，因涉及大量 crypto 计算
});
```

在nodejs下运行

```bash
npm test
```

![](./Snipaste_2025-10-17_17-00-38.png)

结果如图