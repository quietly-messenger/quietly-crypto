package main

/*
#include <stdint.h>
*/
import "C"

import "github.com/quietly-messenger/quietly-crypto/capi"

// Protocol v2. Every function has the same shape: fields in, fields out, a
// return code. What the fields are is in ffi/V2.md, what happens is in
// package capi.

// callV2 adds the pointers to capi.Call. *outLen is always set: to the length
// of the output, to the capacity needed with capi.CodeBuffer, and to 0 otherwise.
func callV2(name string, in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	if outLen == nil {
		return capi.CodeArgument
	}
	*outLen = 0
	if inLen < 0 || inLen > capi.MaxInput || outCap < 0 {
		return capi.CodeArgument
	}
	b, ok := copyIn(in, int(inLen))
	if !ok {
		return capi.CodeArgument
	}
	if out == nil {
		outCap = 0
	}
	res, need, code := capi.Call(name, b, int(outCap))
	if code == capi.CodeBuffer {
		*outLen = C.int(need)
	}
	if code != capi.CodeOK {
		return C.int(code)
	}
	if len(res) > 0 {
		dst, ok := outView(out, len(res))
		if !ok {
			return capi.CodeArgument
		}
		copy(dst, res)
		wipeBytes(res)
	}
	*outLen = C.int(len(res))
	return capi.CodeOK
}

//export quietly_v2_code_new
func quietly_v2_code_new(in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	return callV2("code_new", in, inLen, out, outCap, outLen)
}

//export quietly_v2_code_parse
func quietly_v2_code_parse(in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	return callV2("code_parse", in, inLen, out, outCap, outLen)
}

//export quietly_v2_code_format
func quietly_v2_code_format(in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	return callV2("code_format", in, inLen, out, outCap, outLen)
}

//export quietly_v2_account_key
func quietly_v2_account_key(in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	return callV2("account_key", in, inLen, out, outCap, outLen)
}

//export quietly_v2_fingerprint
func quietly_v2_fingerprint(in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	return callV2("fingerprint", in, inLen, out, outCap, outLen)
}

//export quietly_v2_device_new
func quietly_v2_device_new(in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	return callV2("device_new", in, inLen, out, outCap, outLen)
}

//export quietly_v2_record_new
func quietly_v2_record_new(in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	return callV2("record_new", in, inLen, out, outCap, outLen)
}

//export quietly_v2_self_new
func quietly_v2_self_new(in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	return callV2("self_new", in, inLen, out, outCap, outLen)
}

//export quietly_v2_device_id_new
func quietly_v2_device_id_new(in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	return callV2("device_id_new", in, inLen, out, outCap, outLen)
}

//export quietly_v2_list_first
func quietly_v2_list_first(in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	return callV2("list_first", in, inLen, out, outCap, outLen)
}

//export quietly_v2_list_next
func quietly_v2_list_next(in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	return callV2("list_next", in, inLen, out, outCap, outLen)
}

//export quietly_v2_list_info
func quietly_v2_list_info(in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	return callV2("list_info", in, inLen, out, outCap, outLen)
}

//export quietly_v2_reset_sign
func quietly_v2_reset_sign(in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	return callV2("reset_sign", in, inLen, out, outCap, outLen)
}

//export quietly_v2_delete_sign
func quietly_v2_delete_sign(in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	return callV2("delete_sign", in, inLen, out, outCap, outLen)
}

//export quietly_v2_delete_verify
func quietly_v2_delete_verify(in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	return callV2("delete_verify", in, inLen, out, outCap, outLen)
}

//export quietly_v2_identity_verify
func quietly_v2_identity_verify(in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	return callV2("identity_verify", in, inLen, out, outCap, outLen)
}

//export quietly_v2_recovery_check
func quietly_v2_recovery_check(in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	return callV2("recovery_check", in, inLen, out, outCap, outLen)
}

//export quietly_v2_account_compare
func quietly_v2_account_compare(in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	return callV2("account_compare", in, inLen, out, outCap, outLen)
}

//export quietly_v2_prekeys_new
func quietly_v2_prekeys_new(in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	return callV2("prekeys_new", in, inLen, out, outCap, outLen)
}

//export quietly_v2_safety_number
func quietly_v2_safety_number(in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	return callV2("safety_number", in, inLen, out, outCap, outLen)
}

//export quietly_v2_safety_match
func quietly_v2_safety_match(in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	return callV2("safety_match", in, inLen, out, outCap, outLen)
}

//export quietly_v2_request_sign
func quietly_v2_request_sign(in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	return callV2("request_sign", in, inLen, out, outCap, outLen)
}

//export quietly_v2_pow_register
func quietly_v2_pow_register(in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	return callV2("pow_register", in, inLen, out, outCap, outLen)
}

//export quietly_v2_pow_intro
func quietly_v2_pow_intro(in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	return callV2("pow_intro", in, inLen, out, outCap, outLen)
}

//export quietly_v2_session_initiate
func quietly_v2_session_initiate(in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	return callV2("session_initiate", in, inLen, out, outCap, outLen)
}

//export quietly_v2_session_respond
func quietly_v2_session_respond(in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	return callV2("session_respond", in, inLen, out, outCap, outLen)
}

//export quietly_v2_session_seal
func quietly_v2_session_seal(in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	return callV2("session_seal", in, inLen, out, outCap, outLen)
}

//export quietly_v2_session_open
func quietly_v2_session_open(in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	return callV2("session_open", in, inLen, out, outCap, outLen)
}

//export quietly_v2_session_bucket
func quietly_v2_session_bucket(in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	return callV2("session_bucket", in, inLen, out, outCap, outLen)
}

//export quietly_v2_session_info
func quietly_v2_session_info(in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	return callV2("session_info", in, inLen, out, outCap, outLen)
}

//export quietly_v2_session_choose
func quietly_v2_session_choose(in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	return callV2("session_choose", in, inLen, out, outCap, outLen)
}

//export quietly_v2_envelope_open
func quietly_v2_envelope_open(in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	return callV2("envelope_open", in, inLen, out, outCap, outLen)
}

//export quietly_v2_answer_due
func quietly_v2_answer_due(in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	return callV2("answer_due", in, inLen, out, outCap, outLen)
}

//export quietly_v2_next_generation
func quietly_v2_next_generation(in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	return callV2("next_generation", in, inLen, out, outCap, outLen)
}

//export quietly_v2_attachment_size
func quietly_v2_attachment_size(in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	return callV2("attachment_size", in, inLen, out, outCap, outLen)
}

//export quietly_v2_attachment_encrypt
func quietly_v2_attachment_encrypt(in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	return callV2("attachment_encrypt", in, inLen, out, outCap, outLen)
}

//export quietly_v2_attachment_decrypt
func quietly_v2_attachment_decrypt(in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	return callV2("attachment_decrypt", in, inLen, out, outCap, outLen)
}

//export quietly_v2_attachment_update
func quietly_v2_attachment_update(in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	return callV2("attachment_update", in, inLen, out, outCap, outLen)
}

//export quietly_v2_attachment_finish
func quietly_v2_attachment_finish(in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	return callV2("attachment_finish", in, inLen, out, outCap, outLen)
}

//export quietly_v2_attachment_free
func quietly_v2_attachment_free(in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	return callV2("attachment_free", in, inLen, out, outCap, outLen)
}

//export quietly_v2_link_offer_new
func quietly_v2_link_offer_new(in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	return callV2("link_offer_new", in, inLen, out, outCap, outLen)
}

//export quietly_v2_link_hello_open
func quietly_v2_link_hello_open(in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	return callV2("link_hello_open", in, inLen, out, outCap, outLen)
}

//export quietly_v2_link_grant_open
func quietly_v2_link_grant_open(in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	return callV2("link_grant_open", in, inLen, out, outCap, outLen)
}

//export quietly_v2_link_finish
func quietly_v2_link_finish(in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	return callV2("link_finish", in, inLen, out, outCap, outLen)
}

//export quietly_v2_link_code_read
func quietly_v2_link_code_read(in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	return callV2("link_code_read", in, inLen, out, outCap, outLen)
}

//export quietly_v2_link_offer_open
func quietly_v2_link_offer_open(in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	return callV2("link_offer_open", in, inLen, out, outCap, outLen)
}

//export quietly_v2_link_hello_new
func quietly_v2_link_hello_new(in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	return callV2("link_hello_new", in, inLen, out, outCap, outLen)
}

//export quietly_v2_link_reveal_open
func quietly_v2_link_reveal_open(in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	return callV2("link_reveal_open", in, inLen, out, outCap, outLen)
}

//export quietly_v2_link_record
func quietly_v2_link_record(in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	return callV2("link_record", in, inLen, out, outCap, outLen)
}

//export quietly_v2_link_grant_new
func quietly_v2_link_grant_new(in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	return callV2("link_grant_new", in, inLen, out, outCap, outLen)
}

//export quietly_v2_session_mark
func quietly_v2_session_mark(in *C.uchar, inLen C.int, out *C.uchar, outCap C.int, outLen *C.int) C.int {
	return callV2("session_mark", in, inLen, out, outCap, outLen)
}
