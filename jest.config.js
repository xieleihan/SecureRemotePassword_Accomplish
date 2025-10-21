module.exports = {
    preset: 'ts-jest',
    testEnvironment: 'jsdom',
    testMatch: ['**/*.test.ts'],
    setupFilesAfterEnv: ['<rootDir>/jest.setup.js'],
    collectCoverageFrom: ['**/*.ts', '!**/*.test.ts', '!node_modules/**'],
    transform: {
        '^.+\\.ts$': [
            'ts-jest',
            {
                tsconfig: {
                    module: 'es2020',
                    target: 'ES2020',
                    lib: ['ES2020', 'DOM'],
                    strict: true,
                    esModuleInterop: true,
                    skipLibCheck: true,
                    forceConsistentCasingInFileNames: true,
                    resolveJsonModule: true,
                    allowImportingTsExtensions: true,
                    noEmit: true
                }
            }
        ]
    }
};
