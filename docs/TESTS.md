# Tests

| Test | Rule |
|---|---|
| [TestAppSecrets_CreateAndReadDecryptsAndAudits](../tests/appsecrets_test.go) | Creating a secret encrypts it, CRUD Read never returns value/ciphertext/wrapped_dek, ReadSecret decrypts it, and Auditor records write and read |
| [TestAppSecrets_RotateReplacesCiphertextWithFreshDEK](../tests/appsecrets_test.go) | Updating a secret's value generates a fresh DEK and ciphertext and ReadSecret returns the new value |
| [TestAppSecrets_WrongMasterKeyFailsToDecrypt](../tests/appsecrets_test.go) | ReadSecret fails when unwrapped with a different MasterKey |
| [TestAppSecrets_TenantIsolation](../tests/appsecrets_test.go) | Secrets are isolated by tenant_id for both CRUD writes and ReadSecret |
| [TestAppSecrets_RejectsMissingMasterKey](../tests/appsecrets_test.go) | New rejects nil MasterKey and AESMasterKey rejects keys whose length is not 32 bytes |
