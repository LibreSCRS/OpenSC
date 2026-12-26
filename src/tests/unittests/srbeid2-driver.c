/*
 * srbeid2-driver.c: Unit tests of the second-generation Serbian eID driver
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

#include "torture.h"

#include "sm/sm-eac.h"

static int fake_pace(sc_card_t *card, struct sc_establish_pace_channel_input in,
		struct sc_establish_pace_channel_output *out, enum eac_tr_version version);

/* The driver gets a PACE that needs no card. */
#define perform_pace fake_pace
#include "libopensc/card-srbeid2.c"
#undef perform_pace

#include "libopensc/pkcs15-srbeid2.c"

/* A reader that records the commands and answers from answers[]. */

#define MAX_SENT 10

struct sent {
	u8 cla, ins, p1, p2;
	int cse;
	size_t datalen;
	u8 data[12];
	size_t le;
};

struct answer {
	int rc;
	unsigned int sw;
	const u8 *data;
	size_t len;
};

#define ANSWER(bytes) ((struct answer){SC_SUCCESS, 0x9000, bytes, sizeof bytes})
#define STATUS(sw)    ((struct answer){SC_SUCCESS, sw, NULL, 0})

static struct sent sent[MAX_SENT];
static struct answer answers[MAX_SENT];
static int n_sent, n_keypad, n_pace, pace_rc;

static int
fake_transmit(sc_reader_t *reader, sc_apdu_t *apdu)
{
	static u8 rbuf[SC_MAX_APDU_RESP_SIZE + 2];
	const struct answer *a = &answers[n_sent];
	struct sent *s = &sent[n_sent];

	assert_true(n_sent < MAX_SENT);
	n_sent++;
	*s = (struct sent){apdu->cla, apdu->ins, apdu->p1, apdu->p2, apdu->cse, apdu->datalen, {0}, apdu->le};
	if (apdu->datalen > 0)
		memcpy(s->data, apdu->data, MIN(apdu->datalen, sizeof s->data));
	if (a->rc != SC_SUCCESS)
		return a->rc;
	if (a->len > 0)
		memcpy(rbuf, a->data, a->len);
	rbuf[a->len] = a->sw >> 8;
	rbuf[a->len + 1] = a->sw & 0xFF;
	return sc_apdu_set_resp(reader->ctx, apdu, rbuf, a->len + 2);
}

static int
fake_perform_verify(sc_reader_t *reader, struct sc_pin_cmd_data *data)
{
	(void)reader;
	n_keypad++;
	assert_true(data->cmd == SC_PIN_CMD_VERIFY || (data->flags & SC_PIN_CMD_IMPLICIT_CHANGE));
	data->apdu->sw1 = 0x90;
	data->apdu->sw2 = 0x00;
	return SC_SUCCESS;
}

/* A secure channel that marks what it wraps with CLA bits 0C. */
static int
fake_get_sm_apdu(sc_card_t *card, sc_apdu_t *apdu, sc_apdu_t **sm_apdu)
{
	(void)card;
	*sm_apdu = malloc(sizeof **sm_apdu);
	if (*sm_apdu == NULL)
		return SC_ERROR_OUT_OF_MEMORY;
	**sm_apdu = *apdu;
	(*sm_apdu)->cla |= 0x0C;
	return SC_SUCCESS;
}

static int
fake_free_sm_apdu(sc_card_t *card, sc_apdu_t *apdu, sc_apdu_t **sm_apdu)
{
	(void)card;
	apdu->sw1 = (*sm_apdu)->sw1;
	apdu->sw2 = (*sm_apdu)->sw2;
	apdu->resplen = (*sm_apdu)->resplen;
	free(*sm_apdu);
	*sm_apdu = NULL;
	return SC_SUCCESS;
}

/* With a CAN the host opens a channel, without one the reader does. */
static int
fake_pace(sc_card_t *card, struct sc_establish_pace_channel_input in,
		struct sc_establish_pace_channel_output *out, enum eac_tr_version version)
{
	(void)out;
	(void)version;
	n_pace++;
	assert_int_equal(in.pin_id, SC_PACE_PIN_ID_CAN);
	if (pace_rc != SC_SUCCESS || in.pin_length == 0)
		return pace_rc;
	assert_int_equal(in.pin_length, 6);
	assert_memory_equal(in.pin, "123456", 6);
	card->sm_ctx.ops.get_sm_apdu = fake_get_sm_apdu;
	card->sm_ctx.ops.free_sm_apdu = fake_free_sm_apdu;
	card->sm_ctx.sm_mode = SM_MODE_TRANSMIT;
	return SC_SUCCESS;
}

struct fixture {
	sc_context_t *ctx;
	struct sc_reader_operations reader_ops;
	sc_reader_t reader;
	sc_card_t card;
};

static void
reset_answers(void)
{
	int i;

	n_sent = n_keypad = n_pace = 0;
	for (i = 0; i < MAX_SENT; i++)
		answers[i] = STATUS(0x9000);
}

static int
setup(void **state)
{
	struct fixture *f = calloc(1, sizeof *f);

	assert_non_null(f);
	/* No configuration of this machine */
	setenv("OPENSC_CONF", "/nonexistent", 1);
	unsetenv("SRBEID2_CAN");
	assert_int_equal(sc_establish_context(&f->ctx, "srbeid2-driver"), SC_SUCCESS);
	f->reader_ops.transmit = fake_transmit;
	f->reader_ops.perform_verify = fake_perform_verify;
	f->reader.ctx = f->ctx;
	f->reader.ops = &f->reader_ops;
	f->card.ctx = f->ctx;
	f->card.reader = &f->reader;
	f->card.ops = sc_get_srbeid2_driver()->ops;
	f->card.app_count = -1;
	pace_rc = SC_SUCCESS;
	reset_answers();
	*state = f;
	return 0;
}

static int
teardown(void **state)
{
	struct fixture *f = *state;

	f->card.ops->finish(&f->card);
	if (f->card.algorithm_count > 0)
		sc_clear_ec_params(&f->card.algorithms[0].u._ec.params);
	free(f->card.algorithms);
	sc_free_apps(&f->card);
	sc_free_ef_atr(&f->card);
	sc_release_context(f->ctx);
	free(f);
	unsetenv("SRBEID2_CAN");
	return 0;
}

static const u8 fci_16[] = {0x62, 0x07, 0x80, 0x02, 0x00, 0x10, 0x82, 0x01, 0x01};

/* init() over contactless: 6982, then PACE on the host. */
static void
init_with_pace(sc_card_t *card)
{
	setenv("SRBEID2_CAN", "123456", 1);
	reset_answers();
	answers[0] = STATUS(0x6982);
	answers[2] = STATUS(0x6A82); /* EF.ATR/INFO */
	assert_int_equal(card->ops->init(card), SC_SUCCESS);
	assert_int_equal(card->sm_ctx.sm_mode, SM_MODE_TRANSMIT);
	reset_answers();
}

static struct sc_pin_cmd_data
pin_data(unsigned int cmd, unsigned int flags, const char *pin1, const char *pin2)
{
	struct sc_pin_cmd_data data = {0};

	data.cmd = cmd;
	data.flags = flags;
	data.pin_type = SC_AC_CHV;
	data.pin_reference = 0x92;
	data.puk_reference = 0x93;
	data.pin1.data = (const u8 *)pin1;
	data.pin1.len = pin1 ? strlen(pin1) : 0;
	data.pin2.data = (const u8 *)pin2;
	data.pin2.len = pin2 ? strlen(pin2) : 0;
	return data;
}

/* The ATR of the contact interface is not specific to the card. */
static void
torture_match_contact(void **state)
{
	static const u8 atr[] = {0x3B, 0xDE, 0x97, 0x00, 0x80, 0x31, 0xFE, 0x45, 0x53, 0x43, 0x45, 0x20,
			0x38, 0x2E, 0x30, 0x2D, 0x43, 0x32, 0x56, 0x30, 0x0D, 0x0A, 0x2D};
	u8 ef_dir[] = {0x61, 0x0E, 0x4F, 0x06, 0xF3, 0x81, 0x00, 0x00, 0x02, 0x53, 0x51, 0x04, 0x3F, 0x00, 0x0F, 0xF3};
	struct fixture *f = *state;
	int gen2;

	memcpy(f->card.atr.value, atr, sizeof atr);
	f->card.atr.len = sizeof atr;
	for (gen2 = 1; gen2 >= 0; gen2--) {
		reset_answers();
		answers[0] = ANSWER(fci_16);
		answers[1] = ANSWER(ef_dir);
		assert_int_equal(f->card.ops->match_card(&f->card), gen2);
		assert_int_equal(n_sent, 2);
		ef_dir[8] = 0x01;
	}
	reset_answers();
	answers[0] = STATUS(0x6A82);
	assert_int_equal(f->card.ops->match_card(&f->card), 0);
}

static void
torture_contact(void **state)
{
	struct fixture *f = *state;
	u8 buf[1000];

	assert_int_equal(f->card.ops->init(&f->card), SC_SUCCESS);
	assert_int_equal(n_sent, 1);
	assert_int_equal(n_pace, 0);
	assert_int_equal(f->card.app_count, 0);
	assert_true(f->card.caps & SC_CARD_CAP_APDU_EXT);
	(void)sc_get_challenge(&f->card, buf, sizeof buf);
	assert_int_equal(sent[1].le, SC_MAX_APDU_RESP_SIZE);
	n_sent = 1;
	assert_int_equal(sc_logout(&f->card), SC_SUCCESS);
	assert_int_equal(n_sent, 2);
	assert_int_equal(sent[1].ins, 0xA4);
	assert_int_equal(sent[1].p1, 0x04);
}

/* PACE by the host: EF.ATR/INFO, the application and DF 0DF5 follow through
 * the channel, and a read is as long as the card and the reader allow. */
static void
torture_host_pace(void **state)
{
	static const struct {
		u8 max_resp[2];
		size_t reader_max, le;
	} cases[] = {
			{{0x03, 0xC0}, 0,	  927},
			{{0x03, 0xC0}, 512, 479},
			{{0x01, 0x25}, 0,	  271},
			{{0x01, 0x24}, 0,	  256},
	};
	struct fixture *f = *state;
	u8 buf[1000];
	size_t i;
	int j;

	setenv("SRBEID2_CAN", "123456", 1);
	for (i = 0; i < sizeof cases / sizeof cases[0]; i++) {
		const u8 ef_atr[] = {0x47, 0x03, 0xF6, 0x21, 0xE0, 0x7F, 0x66, 0x08, 0x02, 0x02, 0x03, 0xC0,
				0x02, 0x02, cases[i].max_resp[0], cases[i].max_resp[1]};

		reset_answers();
		sc_free_ef_atr(&f->card);
		f->card.caps = 0;
		f->card.max_recv_size = 0;
		f->reader.max_recv_size = cases[i].reader_max;
		answers[1] = ANSWER(fci_16);
		answers[2] = ANSWER(ef_atr);
		assert_int_equal(srbeid2_start_pace(&f->card), SC_SUCCESS);
		assert_int_equal(n_sent, 5);
		assert_int_equal(sent[3].p1, 0x04);
		assert_int_equal(sent[4].p1, 0x08);
		assert_memory_equal(sent[4].data, "\x0D\xF5", 2);
		for (j = 1; j < 5; j++)
			assert_int_equal(sent[j].cla, 0x0C);
		sc_read_binary(&f->card, 0, buf, sizeof buf, NULL);
		assert_int_equal(sent[5].le, cases[i].le);
	}
}

/* Without a CAN nothing is sent, unless the reader asks for it. */
static void
torture_pace_without_can(void **state)
{
	struct fixture *f = *state;

	setenv("SRBEID2_CAN", "", 1);
	assert_int_equal(srbeid2_start_pace(&f->card), SC_ERROR_INVALID_ARGUMENTS);
	assert_int_equal(n_sent + n_pace, 0);
	f->reader.capabilities |= SC_READER_CAP_PACE_GENERIC;
	assert_int_equal(srbeid2_start_pace(&f->card), SC_SUCCESS);
	assert_int_equal(n_pace, 1);
	assert_int_equal(n_sent, 3);
}

/* When init() gives the card back, the channel and what was read are gone. */
static void
torture_init_fails(void **state)
{
	struct fixture *f = *state;

	setenv("SRBEID2_CAN", "123456", 1);
	answers[0] = STATUS(0x6982);
	answers[2] = STATUS(0x6A82);
	answers[3] = STATUS(0x6A82);
	assert_int_equal(f->card.ops->init(&f->card), SC_ERROR_INVALID_CARD);
	assert_int_equal(n_sent, 4);
	assert_null(f->card.ef_atr);
	assert_int_equal(f->card.sm_ctx.sm_mode, SM_MODE_NONE);
}

/* No PIN, no use of a key and no activation, and nothing is sent. */
static void
assert_channel_is_wanted(sc_card_t *card)
{
	struct sc_pin_cmd_data data = pin_data(SC_PIN_CMD_VERIFY, 0, "123456", NULL);
	sc_cardctl_activate_key_t key = {0x46};
	sc_security_env_t env = {0};
	const int before = n_sent;

	env.operation = SC_SEC_OPERATION_SIGN;
	env.flags = SC_SEC_ENV_KEY_REF_PRESENT;
	env.key_ref[0] = 0x46;
	env.key_ref_len = 1;
	assert_int_equal(sc_pin_cmd(card, &data), SC_ERROR_SM_NOT_INITIALIZED);
	assert_int_equal(sc_set_security_env(card, &env, 0), SC_ERROR_SM_NOT_INITIALIZED);
	assert_int_equal(sc_card_ctl(card, SC_CARDCTL_ACTIVATE_KEY, &key), SC_ERROR_SM_NOT_INITIALIZED);
	assert_int_equal(n_sent, before);
}

/* Once the channel is lost no PIN is sent, until logout has opened a new one. */
static void
torture_no_pin_after_channel_loss(void **state)
{
	struct fixture *f = *state;
	struct sc_pin_cmd_data data = pin_data(SC_PIN_CMD_VERIFY, 0, "123456", NULL);
	u8 buf[8];

	init_with_pace(&f->card);
	assert_int_equal(sc_pin_cmd(&f->card, &data), SC_SUCCESS);
	assert_int_equal(sent[0].ins, 0x20);
	assert_int_equal(sent[0].cla, 0x0C);

	answers[1].rc = SC_ERROR_SM_NO_SESSION_KEYS;
	assert_true(sc_get_data(&f->card, 0xBF8012, buf, sizeof buf) < 0);
	assert_channel_is_wanted(&f->card);

	reset_answers();
	assert_int_equal(sc_logout(&f->card), SC_SUCCESS);
	assert_int_equal(n_pace, 1);
	assert_int_equal(sc_pin_cmd(&f->card, &data), SC_SUCCESS);
	assert_int_equal(sent[n_sent - 1].cla, 0x0C);

	/* DF 0DF5 is selected last and must not take the channel with it. */
	reset_answers();
	answers[1] = STATUS(0x6A82);
	answers[3].rc = SC_ERROR_SM_NO_SESSION_KEYS;
	assert_int_equal(sc_logout(&f->card), SC_ERROR_SM_NOT_INITIALIZED);
	assert_int_equal(n_sent, 4);
}

/* If PACE fails on logout, the old channel is not used, on the host or in
 * the reader, until a logout succeeds. */
static void
torture_logout_fails(void **state)
{
	struct fixture *f = *state;
	struct sc_pin_cmd_data data = pin_data(SC_PIN_CMD_VERIFY, 0, "123456", NULL);
	int by_reader;

	for (by_reader = 0; by_reader < 2; by_reader++) {
		reset_answers();
		pace_rc = SC_SUCCESS;
		if (by_reader) {
			unsetenv("SRBEID2_CAN");
			f->reader.capabilities |= SC_READER_CAP_PACE_GENERIC;
			f->card.flags = SRBEID2_PACE_USED;
			sc_sm_stop(&f->card);
			assert_int_equal(sc_pin_cmd(&f->card, &data), SC_SUCCESS);
		} else {
			init_with_pace(&f->card);
		}
		pace_rc = SC_ERROR_READER;
		assert_int_equal(sc_logout(&f->card), SC_ERROR_READER);
		assert_int_equal(f->card.sm_ctx.sm_mode, SM_MODE_NONE);
		reset_answers();
		assert_channel_is_wanted(&f->card);
		pace_rc = SC_SUCCESS;
		assert_int_equal(sc_logout(&f->card), SC_SUCCESS);
		assert_int_equal(sc_pin_cmd(&f->card, &data), SC_SUCCESS);
	}
}

/* CHANGE and UNBLOCK are a VERIFY and a second command without the old
 * value. The keypad gets only what is missing, and nothing under a channel. */
static void
torture_change_and_unblock(void **state)
{
	// clang-format off
	static const struct {
		unsigned int cmd, flags;
		const char *pin1, *pin2;
		unsigned int sw[2];
		int r, n_sent, n_keypad;
		u8 verify_p2, ins, p1;
	} cases[] = {
		{SC_PIN_CMD_CHANGE, 0, "1234", "567890", {0x9000, 0x9000}, SC_SUCCESS, 2, 0, 0x92, 0x24, 0x01},
		{SC_PIN_CMD_CHANGE, 0, "1234", "567890", {0x63C2, 0}, SC_ERROR_PIN_CODE_INCORRECT, 1, 0, 0x92, 0, 0},
		/* The VERIFY took the old value: not a wrong PIN */
		{SC_PIN_CMD_CHANGE, 0, "1234", "567890", {0x9000, 0x63C2}, SC_ERROR_CARD_CMD_FAILED, 2, 0, 0x92, 0x24, 0x01},
		{SC_PIN_CMD_CHANGE, 0, "1234", NULL, {0, 0}, SC_ERROR_INVALID_ARGUMENTS, 0, 0, 0, 0, 0},
		{SC_PIN_CMD_CHANGE, SC_PIN_CMD_USE_PINPAD, "1234", NULL, {0x9000, 0}, SC_SUCCESS, 1, 1, 0x92, 0, 0},
		{SC_PIN_CMD_CHANGE, SC_PIN_CMD_USE_PINPAD, NULL, NULL, {0, 0}, SC_SUCCESS, 0, 2, 0, 0, 0},
		{SC_PIN_CMD_UNBLOCK, 0, "1234", "567890", {0x9000, 0x9000}, SC_SUCCESS, 2, 0, 0x93, 0x2C, 0x02},
		{SC_PIN_CMD_UNBLOCK, 0, "1234", NULL, {0x9000, 0x9000}, SC_SUCCESS, 2, 0, 0x93, 0x2C, 0x03},
		{SC_PIN_CMD_UNBLOCK, 0, NULL, "567890", {0, 0}, SC_ERROR_INVALID_PIN_LENGTH, 0, 0, 0, 0, 0},
	};
	// clang-format on
	struct fixture *f = *state;
	struct sc_pin_cmd_data data;
	size_t i;

	for (i = 0; i < sizeof cases / sizeof cases[0]; i++) {
		reset_answers();
		answers[0] = STATUS(cases[i].sw[0]);
		answers[1] = STATUS(cases[i].sw[1]);
		data = pin_data(cases[i].cmd, cases[i].flags, cases[i].pin1, cases[i].pin2);
		assert_int_equal(sc_pin_cmd(&f->card, &data), cases[i].r);
		assert_int_equal(n_sent, cases[i].n_sent);
		assert_int_equal(n_keypad, cases[i].n_keypad);
		if (n_sent > 0) {
			assert_int_equal(sent[0].ins, 0x20);
			assert_int_equal(sent[0].p2, cases[i].verify_p2);
			assert_int_equal(sent[0].datalen, 4);
		}
		if (n_sent > 1) {
			assert_int_equal(sent[1].ins, cases[i].ins);
			assert_int_equal(sent[1].p1, cases[i].p1);
			assert_int_equal(sent[1].p2, 0x92);
			assert_int_equal(sent[1].datalen, cases[i].pin2 ? 6 : 0);
		}
	}

	init_with_pace(&f->card);
	data = pin_data(SC_PIN_CMD_VERIFY, SC_PIN_CMD_USE_PINPAD, NULL, NULL);
	assert_int_equal(sc_pin_cmd(&f->card, &data), SC_ERROR_NOT_SUPPORTED);
	assert_int_equal(n_sent + n_keypad, 0);
}

/* The state comes from GET DATA, never from a VERIFY. */
static void
torture_pin_info(void **state)
{
	// clang-format off
	static const struct {
		u8 left, life_cycle, uses;
		int has_usage;
		u8 transport;
		int r, tries_left, needs_change, n_sent;
	} cases[] = {
		{2, 0x05, 0xFF, 1, 0, SC_SUCCESS, 2, 0, 2},
		{2, 0x05, 0xFF, 1, 1, SC_SUCCESS, 2, 1, 2},
		{2, 0x05, 0xFF, 0, 0, SC_ERROR_DATA_OBJECT_NOT_FOUND, -1, 0, 2},
		{0, 0x05, 0xFF, 0, 0, SC_SUCCESS, 0, 0, 1},
		{3, 0x05, 0x00, 0, 0, SC_SUCCESS, 0, 0, 1},	/* a PUK with no uses left */
		{3, 0x04, 0xFF, 0, 0, SC_ERROR_REF_DATA_NOT_USABLE, -1, 0, 1},
	};
	// clang-format on
	struct fixture *f = *state;
	size_t i;

	for (i = 0; i < sizeof cases / sizeof cases[0]; i++) {
		const u8 control[] = {0x70, 0x1C, 0xBF, 0x80, 0x12, 0x18, 0x62, 0x16, 0x82, 0x03, 0x10, 0x41, 0x22,
				0x83, 0x02, 0x00, 0x12, 0x9A, 0x01, 0x03, 0x9B, 0x01, cases[i].left,
				0x8A, 0x01, cases[i].life_cycle, 0x9D, 0x02, cases[i].uses, cases[i].uses};
		const u8 usage[] = {0x70, 0x0A, 0xBF, 0x80, 0x12, 0x06, 0x7F, 0x41, 0x03, 0x40, 0x01, cases[i].transport};
		struct sc_pin_cmd_data data = pin_data(SC_PIN_CMD_GET_INFO, 0, NULL, NULL);

		data.pin1.tries_left = -1;
		reset_answers();
		answers[0] = ANSWER(control);
		answers[1] = cases[i].has_usage ? ANSWER(usage) : STATUS(0x6A88);
		assert_int_equal(sc_pin_cmd(&f->card, &data), cases[i].r);
		assert_int_equal(data.pin1.tries_left, cases[i].tries_left);
		assert_int_equal(!!(data.pin1.logged_in & SC_PIN_STATE_NEEDS_CHANGE), cases[i].needs_change);
		assert_int_equal(n_sent, cases[i].n_sent);
		assert_int_equal(sent[0].ins, 0xCB);
	}
}

/* The tag names the object and which part of it. The card is not asked for
 * object 0 or the CAN. */
static void
torture_get_data(void **state)
{
	static const unsigned int refused[] = {0xBF8000, 0xBF8002, 0x7F4102, 0xBF8092, 0x5F01, 0x0101};
	struct fixture *f = *state;
	u8 buf[SC_MAX_APDU_RESP_SIZE];
	size_t i;

	assert_int_equal(sc_get_data(&f->card, 0xBF8012, buf, sizeof buf), 0);
	assert_memory_equal(sent[0].data, "\x4D\x08\x70\x06\xBF\x80\x12\x02\x62\x80", 10);
	assert_int_equal(sc_get_data(&f->card, 0x7F4112, buf, sizeof buf), 0);
	assert_memory_equal(sent[1].data, "\x4D\x09\x70\x07\xBF\x80\x12\x03\x7F\x41\x80", 11);
	for (i = 0; i < sizeof refused / sizeof refused[0]; i++)
		assert_int_equal(sc_get_data(&f->card, refused[i], buf, sizeof buf), SC_ERROR_NOT_SUPPORTED);
	assert_int_equal(n_sent, 2);
}

/* Only a deactivated key with an identifier is activated, and it counts only
 * if the key reads as activated afterwards. */
static void
torture_activate_key(void **state)
{
	// clang-format off
	static const struct {
		u8 type, id, before, after;
		unsigned int sw;
		int r, n_sent;
	} cases[] = {
		{0x5B, 0x46, 0x04, 0x05, 0x9000, SC_SUCCESS, 3},
		{0x5B, 0x46, 0x04, 0x04, 0x9000, SC_ERROR_CARD_CMD_FAILED, 3},
		{0x5B, 0x46, 0x04, 0x05, 0x6982, SC_ERROR_SECURITY_STATUS_NOT_SATISFIED, 2},
		{0x5B, 0x46, 0x05, 0x05, 0x9000, SC_ERROR_NOT_ALLOWED, 1},
		{0x5B, 0x46, 0x03, 0x05, 0x9000, SC_ERROR_NOT_ALLOWED, 1},
		{0x41, 0x46, 0x04, 0x05, 0x9000, SC_ERROR_NOT_ALLOWED, 1},
		{0x5B, 0x00, 0x04, 0x05, 0x9000, SC_ERROR_NOT_ALLOWED, 1},
	};
	// clang-format on
	sc_cardctl_activate_key_t args = {0x46};
	struct fixture *f = *state;
	size_t i;

	for (i = 0; i < sizeof cases / sizeof cases[0]; i++) {
		u8 before[] = {0x70, 0x11, 0xBF, 0x80, 0x46, 0x0D, 0x62, 0x0B, 0x82, 0x02, 0x10, cases[i].type,
				0x83, 0x02, 0x00, cases[i].id, 0x8A, 0x01, cases[i].before};
		u8 after[sizeof before];

		memcpy(after, before, sizeof before);
		after[sizeof after - 1] = cases[i].after;
		reset_answers();
		answers[0] = ANSWER(before);
		answers[1] = STATUS(cases[i].sw);
		answers[2] = ANSWER(after);
		assert_int_equal(sc_card_ctl(&f->card, SC_CARDCTL_ACTIVATE_KEY, &args), cases[i].r);
		assert_int_equal(n_sent, cases[i].n_sent);
		if (n_sent > 1) {
			assert_int_equal(sent[1].cla, 0x80);
			assert_int_equal(sent[1].ins, 0x44);
			assert_memory_equal(sent[1].data, "\x00\x46", 2);
		}
	}
}

/* The key directory gives RSA usages to an EC key and no curve size. */
static void
torture_key_attributes(void **state)
{
	/* userConsent 1, usage decrypt and nonRepudiation, key 46 in 3F000DF5 */
	static const u8 prkdf[] = {0xA0, 0x28, 0x30, 0x0D, 0x0C, 0x01, 'k', 0x03, 0x02, 0x06, 0xC0,
			0x04, 0x01, 0x22, 0x02, 0x01, 0x01, 0x30, 0x0B, 0x04, 0x01, 0x46, 0x03, 0x03,
			0x06, 0x40, 0x40, 0x02, 0x01, 0x46, 0xA1, 0x0A, 0x30, 0x08, 0x30, 0x06, 0x04,
			0x04, 0x3F, 0x00, 0x0D, 0xF5};
	static const u8 fci[] = {0x62, 0x07, 0x80, 0x02, 0x00, sizeof prkdf, 0x82, 0x01, 0x01};
	struct fixture *f = *state;
	struct sc_pkcs15_card *p15card = sc_pkcs15_card_new();
	struct sc_pkcs15_object *key = NULL;
	struct sc_pkcs15_prkey_info *info;
	sc_path_t path;

	assert_non_null(p15card);
	p15card->card = &f->card;
	p15card->file_app = sc_file_new();
	assert_non_null(p15card->file_app);
	sc_format_path("3F0050154400", &path);
	assert_int_equal(sc_pkcs15_add_df(p15card, SC_PKCS15_PRKDF, &path), SC_SUCCESS);
	answers[0] = ANSWER(fci);
	answers[1] = ANSWER(prkdf);
	assert_int_equal(srbeid2_parse_df(p15card, p15card->df_list), SC_SUCCESS);
	assert_int_equal(sc_pkcs15_get_objects(p15card, SC_PKCS15_TYPE_PRKEY_EC, &key, 1), 1);
	info = key->data;
	assert_int_equal(info->field_length, 384);
	assert_int_equal(info->usage, SC_PKCS15_PRKEY_USAGE_NONREPUDIATION);
	assert_int_equal(key->user_consent, 1);
	sc_pkcs15_card_free(p15card);
}

#define T(test) cmocka_unit_test_setup_teardown(test, setup, teardown)

int
main(void)
{
	const struct CMUnitTest tests[] = {
			T(torture_match_contact),
			T(torture_contact),
			T(torture_host_pace),
			T(torture_pace_without_can),
			T(torture_init_fails),
			T(torture_no_pin_after_channel_loss),
			T(torture_logout_fails),
			T(torture_change_and_unblock),
			T(torture_pin_info),
			T(torture_get_data),
			T(torture_activate_key),
			T(torture_key_attributes),
	};

	return cmocka_run_group_tests(tests, NULL, NULL);
}
