package i18n

// allDeclaredP2T1Keys 返回 ADR-020 Phase P2-T1 在本包声明的全部强类型 MessageID 常量，
// 供 keys_bijection_test.go 合并校验与 corecatalog/usecase 的 100% 精确双射。
func allDeclaredP2T1Keys() []MessageID {
	return []MessageID{
		KeyUCSessPrivDirectTTYUnsupported,
		KeyUCSessSpillSymlinkRejected,
		KeyUCSessSpillHomeDrift,
		KeyUCSessSpillSizeLimit,
		KeyUCTransferLocalFsOpForbidden,
		KeyUCTransferLocalProtectedPath,
		KeyUCTransferSelfCopyForbidden,
		KeyUCTransferSubtreeOverlap,
		KeyUCTransferRelayHopCapacity,
		KeyUCTransferBatchFailed,
		KeyUCTransferPatchFuzzyMulti,
	}
}
