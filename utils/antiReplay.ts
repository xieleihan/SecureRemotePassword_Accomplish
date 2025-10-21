/**
 * 防重放攻击模块
 * 使用时间戳和 nonce 机制防止请求重放攻击
 */

interface ReplayProtection {
    timestamp: number;
    nonce: string;
    expiresAt: number;
}

const REPLAY_WINDOW = 5 * 60 * 1000; // 5分钟时间窗口

// 存储已使用的 nonce，防止重放
const usedNonces = new Map<string, number>();

/**
 * 生成唯一的 nonce
 * @returns 随机字符串
 */
function generateNonce(): string {
    const array = new Uint8Array(32);
    window.crypto.getRandomValues(array);
    return Array.from(array, byte => byte.toString(16).padStart(2, '0')).join('');
}

/**
 * 生成防重放保护数据
 * @returns 包含时间戳和 nonce 的对象
 */
function generateReplayProtection(): ReplayProtection {
    const timestamp = Date.now();
    const nonce = generateNonce();
    const expiresAt = timestamp + REPLAY_WINDOW;

    return {
        timestamp,
        nonce,
        expiresAt
    };
}

/**
 * 验证防重放保护数据
 * @param protection 防重放保护数据
 * @returns 验证是否通过
 */
function verifyReplayProtection(protection: ReplayProtection): boolean {
    const now = Date.now();

    // 检查时间戳是否过期
    if (now > protection.expiresAt) {
        return false;
    }

    // 检查时间戳是否在合理范围内（不能太早）
    if (now - protection.timestamp > REPLAY_WINDOW) {
        return false;
    }

    // 检查 nonce 是否已被使用
    if (usedNonces.has(protection.nonce)) {
        return false;
    }

    // 标记 nonce 为已使用
    usedNonces.set(protection.nonce, now);

    // 清理过期的 nonce（定期清理）
    cleanupExpiredNonces();

    return true;
}

/**
 * 清理过期的 nonce
 */
function cleanupExpiredNonces(): void {
    const now = Date.now();
    const expiredNonces: string[] = [];

    usedNonces.forEach((timestamp, nonce) => {
        if (now - timestamp > REPLAY_WINDOW) {
            expiredNonces.push(nonce);
        }
    });

    expiredNonces.forEach(nonce => usedNonces.delete(nonce));
}

/**
 * 重置防重放存储
 */
function resetReplayProtection(): void {
    usedNonces.clear();
}

export {
    generateReplayProtection,
    verifyReplayProtection,
    generateNonce,
    resetReplayProtection,
    ReplayProtection,
    REPLAY_WINDOW
};