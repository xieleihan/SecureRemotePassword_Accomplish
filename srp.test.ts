
import { returnVerifierAndSalt } from './RegisterChallengeResponse';
import {
    generateClientEphemeral,
    computeClientSessionKey,
    computeM1,
    verifyM2
} from './LogninChallengeResponse';

interface StoredReplayProtection{
    timestamp: number;
    nonce: string;
    expiresAt: number;
    username: string;
    createdAt: number;
}

class MockServerDatabase{
    private usedReplayProtections: Map<string, StoredReplayProtection> = new Map();
    private readonly REPLAY_WINDOW = 5 * 60 * 1000; // 5分钟

    /**
     * 验证防重放保护数据
     */
    verifyAndStoreReplayProtection(
        username: string,
        protection: { timestamp: number; nonce: string; expiresAt: number }
    ): { valid: boolean; reason?: string } {
        const now = Date.now();

        // 检查时间戳是否过期
        if (now > protection.expiresAt) {
            return { valid: false, reason: '时间戳已过期' };
        }

        // 检查时间戳是否在合理范围内（不能太早）
        if (now - protection.timestamp > this.REPLAY_WINDOW) {
            return { valid: false, reason: '时间戳超出时间窗口' };
        }

        // 检查时间戳不能是未来时间（允许5秒时钟偏差）
        if (protection.timestamp - now > 5000) {
            return { valid: false, reason: '时间戳来自未来' };
        }

        // 检查 nonce 是否已被使用
        const key = `${username}:${protection.nonce}`;
        if (this.usedReplayProtections.has(key)) {
            return { valid: false, reason: 'nonce 已被使用，可能是重放攻击' };
        }

        // 存储该防重放保护数据
        this.usedReplayProtections.set(key, {
            timestamp: protection.timestamp,
            nonce: protection.nonce,
            expiresAt: protection.expiresAt,
            username,
            createdAt: now
        });

        // 清理过期数据
        this.cleanupExpiredProtections();

        return { valid: true };
    }

    /**
     * 清理过期的防重放保护数据
     */
    private cleanupExpiredProtections(): void {
        const now = Date.now();
        const expiredKeys: string[] = [];

        this.usedReplayProtections.forEach((value, key) => {
            if (now > value.expiresAt) {
                expiredKeys.push(key);
            }
        });

        expiredKeys.forEach(key => this.usedReplayProtections.delete(key));
    }

    /**
     * 重置数据库（仅用于测试）
     */
    reset(): void {
        this.usedReplayProtections.clear();
    }

    /**
     * 获取已存储的防重放保护数据数量（仅用于调试）
     */
    getStoredCount(): number {
        return this.usedReplayProtections.size;
    }
}

const mockDatabase = new MockServerDatabase();

async function mockServerLogin(salt: string, verifier: string, A: string, replayProtection: { timestamp: number; nonce: string; expiresAt: number }) {
    // 服务端计算 M1（用于验证客户端）
    const username = 'testuser';
    const replayCheck = mockDatabase.verifyAndStoreReplayProtection(username, replayProtection);
    if (!replayCheck.valid) {
        throw new Error(`重放攻击检测：${replayCheck.reason}`);
    }
    const N = BigInt('0x' + 'EEAF0AB9ADB38DD69C33F80AFA8FC5E86072618775FF3C0B9EA2314C9C256576D674DF7496EA81D3383B4813D692C6E0E0D5D8E250B98BE48E495C1D6089DAD15DC7D7B46154D6B6CE8EF4AD69B15D4982559B297BCF1885C529F566660E57EC68EDBC3C05726CC02FD4CBF4976EAA9AFD5138FE8376435B9FC61D2FC0EB06E3');
    const g = 2n;

    // 生成服务端临时私钥 b
    const bBytes = new Uint8Array(32);
    crypto.getRandomValues(bBytes);
    const bHex = Array.from(bBytes, b => b.toString(16).padStart(2, '0')).join('');
    const b = BigInt('0x' + bHex);

    // 计算 B = k*v + g^b mod N
    // 先计算 k = H(N || g)
    const sha512 = async (data: Uint8Array) => {
        const hashBuffer = await global.crypto.subtle.digest('SHA-512', data.slice());
        return new Uint8Array(hashBuffer);
    };

    const bigIntToUint8Array = (num: bigint): Uint8Array => {
        const hex = num.toString(16).padStart(num.toString(16).length + (num.toString(16).length % 2), '0');
        return new Uint8Array(hex.match(/.{1,2}/g)!.map(byte => parseInt(byte, 16)));
    };

    const NBytes = bigIntToUint8Array(N);
    const gBytes = bigIntToUint8Array(g);
    const ng = new Uint8Array(NBytes.length + gBytes.length);
    ng.set(NBytes); ng.set(gBytes, NBytes.length);
    const kHash = await sha512(ng);
    const k = BigInt('0x' + Array.from(kHash).map(b => b.toString(16).padStart(2, '0')).join(''));

    const v = BigInt('0x' + verifier);
    const gb = await modPow(g, b, N);
    const B = (k * v + gb) % N;
    const BHex = B.toString(16);

    // 计算 u = H(A || B)
    const ABytes = bigIntToUint8Array(BigInt('0x' + A));
    const BBytes = bigIntToUint8Array(B);
    const AB = new Uint8Array(ABytes.length + BBytes.length);
    AB.set(ABytes); AB.set(BBytes, ABytes.length);
    const uHash = await sha512(AB);
    const u = BigInt('0x' + Array.from(uHash).map(b => b.toString(16).padStart(2, '0')).join(''));

    // 服务端计算 S = (A * v^u)^b mod N
    const vu = await modPow(v, u, N);
    const Avu = (BigInt('0x' + A) * vu) % N;
    const S = await modPow(Avu, b, N);
    const SBytes = bigIntToUint8Array(S);
    const KHash = await sha512(SBytes);
    const K = Array.from(KHash).map(b => b.toString(16).padStart(2, '0')).join('');

    
    const encoder = new TextEncoder();
    const IBytes = encoder.encode(username);
    const H_I = await sha512(IBytes);
    const H_N = await sha512(NBytes);
    const H_g = await sha512(gBytes);
    const H_N_xor_H_g = new Uint8Array(H_N.length);
    for (let i = 0; i < H_N.length; i++) H_N_xor_H_g[i] = H_N[i] ^ H_g[i];

    const sBytes = new Uint8Array(salt.match(/.{2}/g)!.map(b => parseInt(b, 16)));
    const ABytes2 = bigIntToUint8Array(BigInt('0x' + A));
    const BBytes2 = bigIntToUint8Array(B);
    const KBytes = new Uint8Array(K.match(/.{2}/g)!.map(b => parseInt(b, 16)));

    const totalLen = H_N_xor_H_g.length + H_I.length + sBytes.length + ABytes2.length + BBytes2.length + KBytes.length;
    const M1_input = new Uint8Array(totalLen);
    let off = 0;
    [H_N_xor_H_g, H_I, sBytes, ABytes2, BBytes2, KBytes].forEach(arr => {
        M1_input.set(arr, off);
        off += arr.length;
    });
    const M1_hash = await sha512(M1_input);
    const M1 = Array.from(M1_hash).map(b => b.toString(16).padStart(2, '0')).join('');

    // 服务端计算 M2 = H(A, M1, K)
    const M2_input = new Uint8Array(ABytes2.length + M1_hash.length + KBytes.length);
    off = 0;
    M2_input.set(ABytes2, off); off += ABytes2.length;
    M2_input.set(M1_hash, off); off += M1_hash.length;
    M2_input.set(KBytes, off);
    const M2_hash = await sha512(M2_input);
    const M2 = Array.from(M2_hash).map(b => b.toString(16).padStart(2, '0')).join('');

    return { salt, B: BHex, M1, M2, K };
}

// 从 RegisterChallengeResponse 导入 modPow
async function modPow(base: bigint, exp: bigint, mod: bigint): Promise<bigint> {
    if (mod === 1n) return 0n;
    let result = 1n;
    base = base % mod;
    while (exp > 0n) {
        if (exp % 2n === 1n) result = (result * base) % mod;
        exp >>= 1n;
        base = (base * base) % mod;
    }
    return result;
}

describe('SRP Protocol Integration Test', () => {
    const username = 'testuser';
    const password = 'mySecurePassword123!';

    test('完整注册 → 登录流程应成功', async () => {
        // 注册阶段：生成 salt 和 verifier 发给后端
        const { salt, verifier,replayProtection } = await returnVerifierAndSalt(password);
        console.log("注册阶段 - 盐:", salt, "验证器:", verifier,"防重放保护:",replayProtection);

        // 生成随机的客户端临时密钥 a 和 A
        const { a, A } = await generateClientEphemeral();
        console.log("客户端临时私钥 a:", a, "临时公钥 A:", A);

        // 服务端响应了
        const server = await mockServerLogin(salt, verifier, A,replayProtection);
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

    test('重放同一请求应该被检测到', async () => {
        // 注册阶段
        const { salt, verifier, replayProtection } = await returnVerifierAndSalt(password);
        const { a, A } = await generateClientEphemeral();

        // 第一次登录请求应该成功
        const server1 = await mockServerLogin(salt, verifier, A, replayProtection);
        expect(server1).toBeDefined();

        // 第二次使用相同的防重放保护数据应该被拒绝
        await expect(
            mockServerLogin(salt, verifier, A, replayProtection)
        ).rejects.toThrow('重放攻击检测');
    }, 20000);

    test('使用过期的时间戳应该被拒绝', async () => {
        const { salt, verifier, replayProtection } = await returnVerifierAndSalt(password);
        const { a, A } = await generateClientEphemeral();

        // 伪造过期的防重放保护数据
        const expiredProtection = {
            timestamp: Date.now() - 10 * 60 * 1000, // 10分钟前
            nonce: replayProtection.nonce,
            expiresAt: Date.now() - 5 * 60 * 1000 // 5分钟前过期
        };

        await expect(
            mockServerLogin(salt, verifier, A, expiredProtection)
        ).rejects.toThrow('重放攻击检测');
    }, 20000);

    test('使用未来时间戳应该被拒绝', async () => {
        const { salt, verifier, replayProtection } = await returnVerifierAndSalt(password);
        const { a, A } = await generateClientEphemeral();

        // 伪造未来的防重放保护数据
        const futureProtection = {
            timestamp: Date.now() + 10 * 1000, // 10秒后
            nonce: replayProtection.nonce,
            expiresAt: Date.now() + 5 * 60 * 1000
        };

        await expect(
            mockServerLogin(salt, verifier, A, futureProtection)
        ).rejects.toThrow('重放攻击检测');
    }, 20000);

    test('同一用户的不同nonce应该都被接受', async () => {
        const { salt, verifier: verifier1, replayProtection: protection1 } = await returnVerifierAndSalt(password);
        const { verifier: verifier2, replayProtection: protection2 } = await returnVerifierAndSalt(password);
        const { a, A } = await generateClientEphemeral();

        // 两个不同的防重放保护数据应该都被接受
        const server1 = await mockServerLogin(salt, verifier1, A, protection1);
        expect(server1).toBeDefined();

        const server2 = await mockServerLogin(salt, verifier2, A, protection2);
        expect(server2).toBeDefined();
    }, 20000);
});