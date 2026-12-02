import { defineConfig } from "oxlint";

export default defineConfig({
    plugins: ["typescript", "unicorn", "import", "promise", "node"],
    env: {
        node: true,
    },
    categories: {
        correctness: "error",
        suspicious: "error",
        pedantic: "error",
        perf: "warn",
        style: "off",
    },
    rules: {
        "no-console": "warn",
        "no-debugger": "error",
        eqeqeq: "error",
        "no-var": "error",
        "prefer-const": "error",
        "object-shorthand": "error",
        curly: "error",
        "no-duplicate-imports": "error",
        "no-useless-constructor": "error",
        "no-unreachable": "error",
        "no-constant-condition": "error",
        "no-self-compare": "error",
        "no-template-curly-in-string": "error",
        "no-unneeded-ternary": "error",
        "typescript/no-explicit-any": "error",
        "typescript/no-non-null-assertion": "error",
        "typescript/no-namespace": "error",
        "typescript/consistent-type-imports": "error",
        "typescript/ban-ts-comment": "error",
        "unicorn/prefer-node-protocol": "error",
        "unicorn/prefer-array-find": "error",
        "unicorn/prefer-array-flat": "error",
        "unicorn/prefer-structured-clone": "error",
        "unicorn/no-array-reduce": "off",
        "unicorn/no-process-exit": "error",
        "unicorn/no-array-sort": "off",
        "unicorn/prefer-event-target": "off",
        "no-inline-comments": "off",
        "max-lines": "off",
        "max-lines-per-function": "off",
        "import/no-cycle": "error",
        "import/no-duplicates": "error",
        "import/no-self-import": "error",
        "promise/no-return-wrap": "error",
        "promise/no-nesting": "warn",
        "typescript/no-unsafe-type-assertion": "off",
        "typescript/no-unnecessary-type-assertion": "off",
        "max-classes-per-file": "off",
        "prefer-readonly-parameter-types": "off",
        "no-underscore-dangle": "error",
    },
    ignorePatterns: ["dist", "coverage", "node_modules", "*.config.js"],
    overrides: [
        {
            // The certificate-path modules legitimately consume one more
            // module each: the resolved certificate-verification policy
            // (certificate-policy.ts) is a separate owner so the option
            // validation, the hostname matcher and the path checks can be
            // read and tested in isolation.
            files: [
                "src/certificates/certificates.ts",
                "src/connection/handshake-messages.ts",
                "src/tls.ts",
            ],
            rules: {
                // handshake-messages.ts gained the ML-DSA fail-closed import
                // (certificates/key-algorithms.js) in 0.6.4.
                "import/max-dependencies": ["error", 13],
            },
        },
        {
            // The two handshake orchestrators compose five layers (record,
            // handshake messages, key schedule, session resumption, connection
            // internals) through their direct submodules — the connection
            // barrel is off limits to them (import cycle), so their module
            // count legitimately exceeds the pedantic default of 10. The
            // TLS 1.2 driver additionally consumes the resolved
            // certificate-verification policy, as the TLS 1.3 driver does.
            files: [
                "src/connection/handshake-driver.ts",
                "src/tls12/driver.ts",
            ],
            rules: {
                // tls12/driver.ts gained the package SignatureScheme type
                // (src/types.js) for the ML-DSA offered-schemes field in 0.6.4.
                "import/max-dependencies": ["error", 13],
            },
        },
    ],
});
