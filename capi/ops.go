package capi

// Ops are the functions of the C interface by name. ffi/V2.md describes
// their fields, and a test compares the two.
var Ops = map[string]Op{
	"code_new":    codeNew,
	"code_parse":  codeParse,
	"code_format": codeFormat,

	"account_key":     accountKey,
	"fingerprint":     fingerprint,
	"device_new":      deviceNew,
	"record_new":      recordNew,
	"self_new":        selfNew,
	"list_first":      listFirst,
	"list_next":       listNext,
	"list_info":       listInfo,
	"reset_sign":      resetSign,
	"delete_sign":     deleteSign,
	"delete_verify":   deleteVerify,
	"identity_verify": identityVerify,
	"recovery_check":  recoveryCheck,
	"prekeys_new":     prekeysNew,
	"safety_number":   safetyNumber,
	"safety_match":    safetyMatch,
	"request_sign":    requestSign,
	"pow_register":    powRegister,
	"pow_intro":       powIntro,

	"session_initiate": sessionInitiate,
	"session_respond":  sessionRespond,
	"session_seal":     sessionSeal,
	"session_open":     sessionOpen,
	"session_bucket":   sessionBucket,
	"session_info":     sessionInfo,
	"session_mark":     sessionMark,
	"session_choose":   sessionChoose,
	"envelope_open":    envelopeOpen,
	"answer_due":       answerDue,
	"next_generation":  nextGeneration,

	"attachment_size":    attachmentSize,
	"attachment_encrypt": attachmentEncrypt,
	"attachment_decrypt": attachmentDecrypt,
	"attachment_update":  attachmentUpdate,
	"attachment_finish":  attachmentFinish,
	"attachment_free":    attachmentFree,
}
