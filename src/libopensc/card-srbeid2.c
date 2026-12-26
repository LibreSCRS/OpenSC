/*
 * card-srbeid2.c: Driver for the second-generation Serbian eID card.
 *
 * Copyright (C) 2026 LibreSCRS contributors
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA
 */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#ifdef ENABLE_SM

#include <stdlib.h>
#include <string.h>

#include "asn1.h"
#include "card-srbeid.h"
#include "cardctl.h"
#include "internal.h"
#include "log.h"
#include "sm/sm-eac.h"

static struct sc_card_operations srbeid2_ops;

static struct sc_card_driver srbeid2_drv = {
		"Serbian eID V2 driver",
		"srbeid2",
		&srbeid2_ops,
		NULL, 0, NULL};

/* Flag of an entry below: EF.DIR has to confirm the card. */
#define SRBEID2_CHECK_EF_DIR 0x00010000
/* Card flags */
#define SRBEID2_PACE_USED 0x00020000 /* by the host or by the reader */
#define SRBEID2_SM_ONLY	  0x00040000 /* no PIN and no key without the channel of the host */

// clang-format off
static const struct sc_atr_table srbeid2_atrs[] = {
	{"3B:8D:80:01:53:52:42:2D:65:49:44:2D:56:32:2E:30:30:6D", NULL,
	 "Serbian eID card V2", SC_CARD_TYPE_SRBEID2_BASE, 0, NULL},
	{"3B:DE:97:00:80:31:FE:45:53:43:45:20:38:2E:30:2D:43:32:56:30:0D:0A:2D", NULL,
	 "Serbian eID card V2 (contact)", SC_CARD_TYPE_SRBEID2_BASE, SRBEID2_CHECK_EF_DIR, NULL},
	{NULL, NULL, NULL, 0, 0, NULL}
};
// clang-format on

#define SRBEID2_EC_FIELD_BITS 384
static struct sc_object_id oid_secp384r1 = {
		{1, 3, 132, 0, 34, -1}
};

/* Object type (tag 82) */
#define SRBEID2_TYPE_PIN 0x1041
/* A private key or a key pair: 1051, 1053, 1059 or 105B */
#define SRBEID2_IS_KEY(type) (((type) & 0xFFF5) == 0x1051)

/* Life cycle (tag 8A) of a PIN or a key */
#define SRBEID2_LCS_INITIALISATION 0x03
#define SRBEID2_LCS_DEACTIVATED	   0x04
#define SRBEID2_LCS_ACTIVATED	   0x05
#define SRBEID2_LCS_TERMINATED	   0x0F

/* sc_get_data() tags, the object number in the low 7 bits. The second one is
 * made up of the template 7F41 and the number. */
#define SRBEID2_DO_CONTROL 0xBF8000
#define SRBEID2_DO_USAGE   0x7F4100

/* The second-generation applet is listed in EF.DIR. */
static int
srbeid2_apps_are_gen2(const sc_card_t *card)
{
	static const u8 applet[] = {0xF3, 0x81, 0x00, 0x00, 0x02};
	int i;

	for (i = 0; i < card->app_count; i++)
		if (card->app[i]->aid.len >= sizeof applet &&
				memcmp(card->app[i]->aid.value, applet, sizeof applet) == 0)
			return 1;
	return 0;
}

static int
srbeid2_match_card(sc_card_t *card)
{
	int i = _sc_match_atr(card, srbeid2_atrs, &card->type), gen2;

	if (i < 0)
		return 0;
	card->name = srbeid2_atrs[i].name;
	if (!(srbeid2_atrs[i].flags & SRBEID2_CHECK_EF_DIR))
		return 1;
	gen2 = sc_enum_apps(card) == SC_SUCCESS && srbeid2_apps_are_gen2(card);
	sc_free_apps(card);
	return gen2;
}

/* OpenSC ends the channel on any SM error and sends what follows in plain.
 * The card then refuses files and keys, but a PIN would be out. After a
 * logout that failed, a channel in the reader may still take both. */
static int
srbeid2_check_channel(const sc_card_t *card)
{
	if ((card->flags & SRBEID2_SM_ONLY) && card->sm_ctx.sm_mode != SM_MODE_TRANSMIT)
		return SC_ERROR_SM_NOT_INITIALIZED;
	return SC_SUCCESS;
}

/* PACE with the CAN, then the application and DF 0DF5. Until 0DF5 is
 * selected, the card answers a SELECT by path into it with a plain 6F00. */
static int
srbeid2_start_pace(sc_card_t *card)
{
	struct sc_establish_pace_channel_input pace = {0};
	const char *can = getenv("SRBEID2_CAN");
	scconf_block *conf = sc_get_conf_block(card->ctx, "card_driver", "srbeid2", 1);
	sc_path_t path;
	size_t max_resp;
	int r;

	if ((can == NULL || can[0] == '\0') && conf != NULL)
		can = scconf_get_str(conf, "can", NULL);
	/* Without a CAN, perform_pace() would ask for it on the terminal. */
	if ((can == NULL || can[0] == '\0') && !(card->reader->capabilities & SC_READER_CAP_PACE_GENERIC)) {
		sc_log(card->ctx, "No CAN given and the reader cannot ask for it");
		return SC_ERROR_INVALID_ARGUMENTS;
	}
	pace.pin_id = SC_PACE_PIN_ID_CAN;
	pace.pin = (const u8 *)can;
	pace.pin_length = can != NULL ? strlen(can) : 0;

	card->flags |= SRBEID2_PACE_USED;
	/* sc_connect_card() sets them only after init(). */
	card->max_send_size = sc_get_max_send_size(card);
	card->max_recv_size = sc_get_max_recv_size(card);

	/* EF.CardAccess is read from the MF. */
	r = sc_select_file(card, sc_get_mf_path(), NULL);
	if (r == SC_SUCCESS)
		r = perform_pace(card, pace, NULL, EAC_TR_VERSION_2_02);
	LOG_TEST_RET(card->ctx, r, "PACE failed");

	card->flags &= ~SRBEID2_SM_ONLY;
	if (card->sm_ctx.sm_mode == SM_MODE_TRANSMIT) {
		card->flags |= SRBEID2_SM_ONLY;
		/* A read may be as long as EF.ATR/INFO and the reader allow for
		 * the protected answer. That is the padded data and 21 bytes: its
		 * header, the protected status, the MAC and the status word. 293
		 * is the least that takes more than a short read. */
		if (card->ef_atr == NULL && sc_parse_ef_atr(card) == SC_SUCCESS) {
			max_resp = card->ef_atr->max_response_apdu;
			if (card->reader->max_recv_size > 0)
				max_resp = MIN(max_resp, card->reader->max_recv_size);
			if (max_resp >= 293) {
				card->caps |= SC_CARD_CAP_APDU_EXT;
				card->max_recv_size = (max_resp - 21) / 16 * 16 - 1;
			}
		}
	}

	r = iso7816_select_aid(card, AID_PKCS15, AID_PKCS15_LEN, NULL, NULL);
	LOG_TEST_RET(card->ctx, r, "PKCS#15 application not selectable");
	sc_format_path("3F000DF5", &path);
	if (sc_select_file(card, &path, NULL) != SC_SUCCESS)
		sc_log(card->ctx, "DF 0DF5 not selectable");
	return srbeid2_check_channel(card);
}

/* Over contact, selecting the application again clears what a PIN granted.
 * Under PACE it does not, but a new PACE session does. */
static int
srbeid2_logout(sc_card_t *card)
{
	int r;

	if (!(card->flags & SRBEID2_PACE_USED))
		return iso7816_select_aid(card, AID_PKCS15, AID_PKCS15_LEN, NULL, NULL);

	r = srbeid2_start_pace(card);
	/* The old channel may still hold the grant, or be gone in the reader. */
	if (r != SC_SUCCESS) {
		sc_sm_stop(card);
		card->flags |= SRBEID2_SM_ONLY;
	}
	return r;
}

/* sc_get_challenge() asks for all the bytes at once. An answer longer than
 * the card can protect ends the channel. */
static int
srbeid2_get_challenge(sc_card_t *card, u8 *rnd, size_t len)
{
	return sc_get_iso7816_driver()->ops->get_challenge(card, rnd, MIN(len, SC_MAX_APDU_RESP_SIZE));
}

/* The card refuses the file reference (tag 81) that
 * iso7816_set_security_env() adds. */
static int
srbeid2_set_security_env(sc_card_t *card, const struct sc_security_env *env, int se_num)
{
	/* 80: algorithm, 84: key reference */
	u8 sbuf[] = {0x80, 0x01, 0x00, 0x84, 0x01, env->key_ref[0]};
	struct sc_apdu apdu;
	u8 p2;
	int r;

	r = srbeid2_check_channel(card);
	if (r != SC_SUCCESS)
		return r;
	if (!(env->flags & SC_SEC_ENV_KEY_REF_PRESENT) || env->key_ref_len != 1)
		return SC_ERROR_INVALID_ARGUMENTS;
	switch (env->operation) {
	case SC_SEC_OPERATION_SIGN:
		p2 = 0xB6;	/* digital signature template */
		sbuf[2] = 0x04; /* plain ECDSA */
		break;
	case SC_SEC_OPERATION_DERIVE:
		p2 = 0xA6;	/* key agreement template */
		sbuf[2] = 0x40; /* ECDH */
		break;
	default:
		return SC_ERROR_INVALID_ARGUMENTS;
	}

	sc_format_apdu_ex(&apdu, 0x00, 0x22, 0x41, p2, sbuf, sizeof sbuf, NULL, 0);
	r = sc_transmit_apdu(card, &apdu);
	LOG_TEST_RET(card->ctx, r, "APDU transmit failed");
	return sc_check_sw(card, apdu.sw1, apdu.sw2);
}

/* The card answers a short Le equal to the signature length with 6700, so
 * the full buffer is offered. */
static int
srbeid2_compute_signature(sc_card_t *card, const u8 *data, size_t datalen, u8 *out, size_t outlen)
{
	u8 sig[SC_MAX_APDU_RESP_SIZE];
	const size_t siglen = 2 * BYTES4BITS(SRBEID2_EC_FIELD_BITS);
	int r;

	if (outlen < siglen)
		return SC_ERROR_BUFFER_TOO_SMALL;
	r = sc_get_iso7816_driver()->ops->compute_signature(card, data, datalen, sig, sizeof sig);
	LOG_TEST_RET(card->ctx, r, "Signing failed");
	r = sc_asn1_sig_value_sequence_to_rs(card->ctx, sig, r, out, siglen);
	LOG_TEST_RET(card->ctx, r, "Converting the signature failed");
	return (int)siglen;
}

/* ECDH. The card takes only the bare uncompressed point, without the byte
 * iso7816_decipher() puts in front, and answers anything else in plain. */
static int
srbeid2_decipher(sc_card_t *card, const u8 *peer_key, size_t peer_key_len, u8 *out, size_t outlen)
{
	struct sc_apdu apdu;
	int r;

	if (peer_key_len != 1 + 2 * BYTES4BITS(SRBEID2_EC_FIELD_BITS) || peer_key[0] != 0x04)
		return SC_ERROR_INVALID_ARGUMENTS;

	sc_format_apdu_ex(&apdu, 0x00, 0x2A, 0x80, 0x9C, peer_key, peer_key_len, out,
			MIN(outlen, SC_MAX_APDU_RESP_SIZE));
	r = sc_transmit_apdu(card, &apdu);
	LOG_TEST_RET(card->ctx, r, "APDU transmit failed");
	r = sc_check_sw(card, apdu.sw1, apdu.sw2);
	LOG_TEST_RET(card->ctx, r, "Key agreement failed");
	return (int)apdu.resplen;
}

/* GET DATA of the control (62) or the usage (7F41) parameters of an object in
 * the current DF. For an object it does not have or does not show, as the
 * CAN, the card answers in plain, which ends the channel. */
static int
srbeid2_get_data(sc_card_t *card, unsigned int tag, u8 *buf, size_t len)
{
	const u8 orf = tag & 0x7F;
	u8 control[] = {0x4D, 0x08, 0x70, 0x06, 0xBF, 0x80, orf, 0x02, 0x62, 0x80};
	u8 usage[] = {0x4D, 0x09, 0x70, 0x07, 0xBF, 0x80, orf, 0x03, 0x7F, 0x41, 0x80};
	const int is_usage = (tag & ~0x7FU) == SRBEID2_DO_USAGE;
	struct sc_apdu apdu;
	int r;

	if ((!is_usage && (tag & ~0x7FU) != SRBEID2_DO_CONTROL) || orf == 0 || orf == SC_PACE_PIN_ID_CAN)
		return SC_ERROR_NOT_SUPPORTED;

	sc_format_apdu_ex(&apdu, 0x00, 0xCB, 0x3F, 0xFF, is_usage ? usage : control,
			is_usage ? sizeof usage : sizeof control, buf, MIN(len, SC_MAX_APDU_RESP_SIZE));
	r = sc_transmit_apdu(card, &apdu);
	LOG_TEST_RET(card->ctx, r, "APDU transmit failed");
	r = sc_check_sw(card, apdu.sw1, apdu.sw2);
	LOG_TEST_RET(card->ctx, r, "Reading the data object failed");
	return (int)apdu.resplen;
}

/* One part of an object, p into buf */
struct srbeid2_part {
	u8 buf[SC_MAX_APDU_RESP_SIZE];
	const u8 *p;
	size_t len;
};

/* The answer to srbeid2_get_data() is 70 { BF 80 orf { 62 or 7F41 } }. */
static int
srbeid2_read_part(sc_card_t *card, unsigned int tag, struct srbeid2_part *part)
{
	const unsigned int tags[] = {0x70, SRBEID2_DO_CONTROL | (tag & 0x7F),
			(tag & ~0x7FU) == SRBEID2_DO_USAGE ? 0x7F41 : 0x62};
	size_t i;
	int r = srbeid2_get_data(card, tag, part->buf, sizeof part->buf);

	if (r < 0)
		return r;
	part->p = part->buf;
	part->len = r;
	for (i = 0; part->p != NULL && i < sizeof tags / sizeof tags[0]; i++)
		part->p = sc_asn1_find_tag(card->ctx, part->p, part->len, tags[i], &part->len);
	return part->p != NULL ? SC_SUCCESS : SC_ERROR_UNKNOWN_DATA_RECEIVED;
}

/* A field of len bytes as a number, -1 if there is none. The type (82) may
 * carry more after it. */
static int
srbeid2_field(sc_card_t *card, const struct srbeid2_part *part, unsigned int tag, size_t len)
{
	size_t n;
	const u8 *p = sc_asn1_find_tag(card->ctx, part->p, part->len, tag, &n);

	if (p == NULL || n < len || (n > len && tag != 0x82))
		return -1;
	return len == 2 ? (p[0] << 8) | p[1] : p[0];
}

/* PIN state from the PIN object: a VERIFY would spend a use of a PUK. */
static int
srbeid2_get_pin_info(sc_card_t *card, struct sc_pin_cmd_data *data)
{
	const u8 orf = data->pin_reference & 0x7F;
	struct srbeid2_part part;
	int r, max_tries, tries_left, needs_change = 0;

	if ((data->pin_reference & ~0x9F) != 0)
		return SC_ERROR_NOT_SUPPORTED;
	r = srbeid2_read_part(card, SRBEID2_DO_CONTROL | orf, &part);
	LOG_TEST_RET(card->ctx, r, "Reading the PIN state failed");
	if (srbeid2_field(card, &part, 0x82, 2) != SRBEID2_TYPE_PIN)
		return SC_ERROR_UNKNOWN_DATA_RECEIVED;
	switch (srbeid2_field(card, &part, 0x8A, 1)) {
	case SRBEID2_LCS_INITIALISATION:
	case SRBEID2_LCS_DEACTIVATED:
	case SRBEID2_LCS_TERMINATED:
		return SC_ERROR_REF_DATA_NOT_USABLE;
	}
	max_tries = srbeid2_field(card, &part, 0x9A, 1);
	tries_left = srbeid2_field(card, &part, 0x9B, 1);
	if (srbeid2_field(card, &part, 0x9D, 2) == 0)
		tries_left = 0; /* a PUK with no uses left */

	/* Without the usage, a transport PIN would read as one that needs no change. */
	if (tries_left != 0) {
		r = srbeid2_read_part(card, SRBEID2_DO_USAGE | orf, &part);
		LOG_TEST_RET(card->ctx, r, "Reading the PIN usage failed");
		/* 40: transport PIN, to be changed before use */
		needs_change = srbeid2_field(card, &part, 0x40, 1) > 0;
	}

	data->pin1.max_tries = max_tries;
	data->pin1.tries_left = tries_left;
	data->pin1.logged_in = SC_PIN_STATE_UNKNOWN;
	if (needs_change)
		data->pin1.logged_in |= SC_PIN_STATE_NEEDS_CHANGE;
	return SC_SUCCESS;
}

/*
 * The card takes the old value only in a VERIFY: a change is VERIFY, then
 * CHANGE REFERENCE DATA with the new value; an unblock is VERIFY of the PUK,
 * then RESET RETRY COUNTER. The PIN pad asks only for what the caller did
 * not give.
 */
static int
srbeid2_change_or_unblock(sc_card_t *card, struct sc_pin_cmd_data *data)
{
	const struct sc_card_operations *iso_ops = sc_get_iso7816_driver()->ops;
	struct sc_pin_cmd_data verify = *data, second = *data;
	int r;

	/* Otherwise found out only after the VERIFY. */
	if (data->cmd == SC_PIN_CMD_CHANGE && data->pin2.len == 0 && !(data->flags & SC_PIN_CMD_USE_PINPAD))
		return SC_ERROR_INVALID_ARGUMENTS;
	if (data->cmd == SC_PIN_CMD_UNBLOCK) {
		if (data->puk_reference == 0)
			return SC_ERROR_NOT_SUPPORTED;
		verify.pin_reference = data->puk_reference;
	}

	verify.cmd = SC_PIN_CMD_VERIFY;
	if (data->pin1.len > 0)
		verify.flags &= ~(unsigned int)SC_PIN_CMD_USE_PINPAD;
	second.pin1.data = NULL;
	second.pin1.len = 0;
	second.flags |= SC_PIN_CMD_IMPLICIT_CHANGE;
	if (data->pin2.len > 0)
		second.flags &= ~(unsigned int)SC_PIN_CMD_USE_PINPAD;

	r = sc_lock(card);
	LOG_TEST_RET(card->ctx, r, "sc_lock() failed");
	r = iso_ops->pin_cmd(card, &verify);
	data->pin1.tries_left = verify.pin1.tries_left;
	data->pin1.logged_in = verify.pin1.logged_in;
	if (r == SC_SUCCESS) {
		r = iso_ops->pin_cmd(card, &second);
		/* The VERIFY took the value, so this is no wrong PIN. */
		if (r == SC_ERROR_PIN_CODE_INCORRECT || r == SC_ERROR_AUTH_METHOD_BLOCKED)
			r = SC_ERROR_CARD_CMD_FAILED;
	}
	sc_unlock(card);
	return r;
}

static int
srbeid2_pin_cmd(sc_card_t *card, struct sc_pin_cmd_data *data)
{
	int r = srbeid2_check_channel(card);

	if (r != SC_SUCCESS)
		return r;
	/* The PIN pad would send the PIN outside the channel. */
	if (card->sm_ctx.sm_mode == SM_MODE_TRANSMIT && (data->flags & SC_PIN_CMD_USE_PINPAD))
		return SC_ERROR_NOT_SUPPORTED;

	switch (data->cmd) {
	case SC_PIN_CMD_GET_INFO:
		return srbeid2_get_pin_info(card, data);
	case SC_PIN_CMD_CHANGE:
	case SC_PIN_CMD_UNBLOCK:
		return srbeid2_change_or_unblock(card, data);
	}
	return sc_get_iso7816_driver()->ops->pin_cmd(card, data);
}

/* 9000 to ACTIVATE is not enough: the key must read as activated afterwards.
 * The step cannot be undone, so only a deactivated key gets it. */
static int
srbeid2_activate_key(sc_card_t *card, unsigned int key_reference)
{
	struct srbeid2_part part;
	struct sc_apdu apdu;
	u8 id[2];
	int r, sdoid;

	if (key_reference < 0x01 || key_reference > 0x7F)
		return SC_ERROR_INVALID_ARGUMENTS;
	r = srbeid2_check_channel(card);
	if (r != SC_SUCCESS)
		return r;

	r = srbeid2_read_part(card, SRBEID2_DO_CONTROL | key_reference, &part);
	LOG_TEST_RET(card->ctx, r, "Reading the key state failed");
	/* ACTIVATE takes the identifier from tag 83; 0000 is none. */
	sdoid = srbeid2_field(card, &part, 0x83, 2);
	if (!SRBEID2_IS_KEY(srbeid2_field(card, &part, 0x82, 2)) || sdoid <= 0 ||
			srbeid2_field(card, &part, 0x8A, 1) != SRBEID2_LCS_DEACTIVATED)
		return SC_ERROR_NOT_ALLOWED;

	id[0] = sdoid >> 8;
	id[1] = sdoid & 0xFF;
	sc_format_apdu_ex(&apdu, 0x80, 0x44, 0x00, 0x07, id, sizeof id, NULL, 0);
	r = sc_transmit_apdu(card, &apdu);
	LOG_TEST_RET(card->ctx, r, "APDU transmit failed");
	r = sc_check_sw(card, apdu.sw1, apdu.sw2);
	LOG_TEST_RET(card->ctx, r, "Activating the key failed");
	r = srbeid2_read_part(card, SRBEID2_DO_CONTROL | key_reference, &part);
	LOG_TEST_RET(card->ctx, r, "Reading the key state failed");
	return srbeid2_field(card, &part, 0x8A, 1) == SRBEID2_LCS_ACTIVATED ? SC_SUCCESS : SC_ERROR_CARD_CMD_FAILED;
}

static int
srbeid2_card_ctl(sc_card_t *card, unsigned long cmd, void *ptr)
{
	int r;

	if (cmd != SC_CARDCTL_ACTIVATE_KEY)
		return SC_ERROR_NOT_SUPPORTED;
	if (ptr == NULL)
		return SC_ERROR_INVALID_ARGUMENTS;
	r = sc_lock(card);
	LOG_TEST_RET(card->ctx, r, "sc_lock() failed");
	r = srbeid2_activate_key(card, ((struct sc_cardctl_activate_key *)ptr)->key_reference);
	sc_unlock(card);
	return r;
}

static int
srbeid2_init(sc_card_t *card)
{
	/* Contactless, the card wants PACE first. */
	int r = iso7816_select_aid(card, AID_PKCS15, AID_PKCS15_LEN, NULL, NULL);

	if (r == SC_ERROR_SECURITY_STATUS_NOT_SATISFIED)
		r = srbeid2_start_pace(card);
	if (r != SC_SUCCESS) {
		sc_log(card->ctx, "PKCS#15 application not reachable: %s", sc_strerror(r));
		/* sc_connect_card() gives the card to the next driver. */
		sc_free_ef_atr(card);
		sc_sm_stop(card);
		return SC_ERROR_INVALID_CARD;
	}
	/* The other applications in EF.DIR hold no PKCS#15 files, and PKCS#11
	 * would try to make a token of each. */
	card->app_count = 0;

	if (!(card->flags & SRBEID2_PACE_USED))
		card->caps |= SC_CARD_CAP_APDU_EXT;

	return _sc_card_add_ec_alg(card, SRBEID2_EC_FIELD_BITS,
			SC_ALGORITHM_ECDSA_RAW | SC_ALGORITHM_ECDSA_HASH_NONE | SC_ALGORITHM_ECDH_CDH_RAW,
			SC_ALGORITHM_EXT_EC_NAMEDCURVE, &oid_secp384r1);
}

struct sc_card_driver *
sc_get_srbeid2_driver(void)
{
	srbeid2_ops = *sc_get_iso7816_driver()->ops;
	srbeid2_ops.match_card = srbeid2_match_card;
	srbeid2_ops.init = srbeid2_init;
	srbeid2_ops.finish = sc_sm_stop;
	srbeid2_ops.logout = srbeid2_logout;
	srbeid2_ops.get_challenge = srbeid2_get_challenge;
	srbeid2_ops.set_security_env = srbeid2_set_security_env;
	srbeid2_ops.compute_signature = srbeid2_compute_signature;
	srbeid2_ops.decipher = srbeid2_decipher;
	srbeid2_ops.pin_cmd = srbeid2_pin_cmd;
	srbeid2_ops.card_ctl = srbeid2_card_ctl;
	srbeid2_ops.get_data = srbeid2_get_data;

	return &srbeid2_drv;
}

#endif /* ENABLE_SM */
