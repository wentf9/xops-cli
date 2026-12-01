package i18n

// allDeclaredP2T2Keys 返回 ADR-020 P2-T2 新增声明的全部强类型消息键，供全仓双射测试聚合校验。
func allDeclaredP2T2Keys() []MessageID {
	return []MessageID{
		KeyUCCredVaultMaintUnavail,
		KeyUCCredVaultConfigSyncFailed,
		KeyUCCredDoctorFixUnavail,
		KeyUCCredDoctorFixTighten,
		KeyUCCredDoctorFixReconcile,
		KeyUCCredDoctorFixPrune,
		KeyUCCredDoctorFixFingerprint,
		KeyUCCredDoctorFixAmbiguousKey,
		KeyUCCredDoctorFixSkipped,
		KeyUCCredDoctorFixFailed,
		KeyUCInvBundleRefMismatch,
		KeyUCInvRememberRequiresCLI,
		KeyUCInvRememberOriginForbid,
		KeyUCInvRememberTrustRequired,
		KeyUCInvRememberAuthForbidden,
		KeyUCInvChallengeRuleExists,
		KeyUCInvChallengeRuleInvalid,
		KeyUCObsDockerListFailed,
	}
}
