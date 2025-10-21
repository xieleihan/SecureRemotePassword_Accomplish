interface WorkerTask {
    resolve: (result: bigint) => void;
    reject: (error: Error) => void;
    data: {
        base: string;
        exponent: string;
        modulus: string;
    };
}

function modPowDirect(base: bigint, exponent: bigint, modulus: bigint): bigint {
    if (modulus === 1n) return 0n;
    let result = 1n;
    base = base % modulus;
    while (exponent > 0n) {
        if (exponent % 2n === 1n) {
            result = (result * base) % modulus;
        }
        exponent = exponent >> 1n;
        base = (base * base) % modulus;
    }
    return result;
}

export class CryptoWorkerPool {
    private workers: Map<Worker, boolean> = new Map();
    private queue: WorkerTask[] = [];
    private poolSize: number;
    private useWorkers: boolean;

    constructor(poolSize: number = 2) {
        this.poolSize = poolSize;
        this.useWorkers = typeof Worker !== 'undefined' && typeof globalThis !== 'undefined' && 'location' in globalThis;
        this.initializeWorkers();
    }

    private initializeWorkers(): void {
        if (!this.useWorkers) return;

        try {
            const url = new URL('./modpow.worker.ts', (globalThis as any).location?.href || 'file://');
            for (let i = 0; i < this.poolSize; i++) {
                const worker = new Worker(url, {
                    type: 'module'
                });
                this.workers.set(worker, false);
            }
        } catch (error) {
            this.useWorkers = false;
        }
    }

    async modPow(
        base: bigint,
        exponent: bigint,
        modulus: bigint
    ): Promise<bigint> {
        if (!this.useWorkers) {
            return Promise.resolve(modPowDirect(base, exponent, modulus));
        }

        return new Promise((resolve, reject) => {
            const task: WorkerTask = {
                resolve,
                reject,
                data: {
                    base: base.toString(),
                    exponent: exponent.toString(),
                    modulus: modulus.toString()
                }
            };
            this.queue.push(task);
            this.processQueue();
        });
    }

    private processQueue(): void {
        if (this.queue.length === 0) return;

        let availableWorker: Worker | null = null;
        for (const [worker, busy] of this.workers) {
            if (!busy) {
                availableWorker = worker;
                break;
            }
        }

        if (!availableWorker) return;

        const task = this.queue.shift();
        if (!task) return;

        this.workers.set(availableWorker, true);

        const messageHandler = (event: MessageEvent) => {
            availableWorker!.removeEventListener('message', messageHandler);
            availableWorker!.removeEventListener('error', errorHandler);
            this.workers.set(availableWorker!, false);

            if (event.data.success) {
                task.resolve(BigInt(event.data.result));
            } else {
                task.reject(new Error(event.data.error));
            }

            this.processQueue();
        };

        const errorHandler = (error: ErrorEvent) => {
            availableWorker!.removeEventListener('message', messageHandler);
            availableWorker!.removeEventListener('error', errorHandler);
            this.workers.set(availableWorker!, false);
            task.reject(new Error(error.message));
            this.processQueue();
        };

        availableWorker.addEventListener('message', messageHandler);
        availableWorker.addEventListener('error', errorHandler);

        availableWorker.postMessage(task.data);
    }

    destroy(): void {
        this.workers.forEach((_, worker) => worker.terminate());
        this.workers.clear();
        this.queue = [];
    }
}

let poolInstance: CryptoWorkerPool | null = null;

export function getWorkerPool(poolSize: number = 2): CryptoWorkerPool {
    if (!poolInstance) {
        poolInstance = new CryptoWorkerPool(poolSize);
    }
    return poolInstance;
}

export function destroyWorkerPool(): void {
    if (poolInstance) {
        poolInstance.destroy();
        poolInstance = null;
    }
}
