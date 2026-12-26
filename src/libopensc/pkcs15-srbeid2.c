/*
 * PKCS#15 emulation layer for the second-generation Serbian eID card.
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

#include "internal.h"
#include "pkcs15.h"

/* The PrKDF does not encode the curve size, and both key directories put RSA
 * usages (decrypt, unwrap, encrypt, wrap) on EC keys. */
static int
srbeid2_parse_df(struct sc_pkcs15_card *p15card, struct sc_pkcs15_df *df)
{
	struct sc_pkcs15_object *obj;
	int r = sc_pkcs15_parse_df(p15card, df);

	LOG_TEST_RET(p15card->card->ctx, r, "DF parse error");
	for (obj = p15card->obj_list; obj != NULL; obj = obj->next) {
		if (obj->type == SC_PKCS15_TYPE_PRKEY_EC) {
			struct sc_pkcs15_prkey_info *info = obj->data;

			info->field_length = 384;
			info->usage &= SC_PKCS15_PRKEY_USAGE_SIGN | SC_PKCS15_PRKEY_USAGE_SIGNRECOVER |
				       SC_PKCS15_PRKEY_USAGE_NONREPUDIATION | SC_PKCS15_PRKEY_USAGE_DERIVE;
		} else if (obj->type == SC_PKCS15_TYPE_PUBKEY_EC) {
			struct sc_pkcs15_pubkey_info *info = obj->data;

			info->field_length = 384;
			info->usage &= SC_PKCS15_PRKEY_USAGE_VERIFY | SC_PKCS15_PRKEY_USAGE_VERIFYRECOVER |
				       SC_PKCS15_PRKEY_USAGE_DERIVE;
		}
	}
	return SC_SUCCESS;
}

int
sc_pkcs15emu_srbeid2_init_ex(struct sc_pkcs15_card *p15card, struct sc_aid *aid)
{
	struct sc_pkcs15_object *can;
	int r;

	if (p15card->card->type != SC_CARD_TYPE_SRBEID2_BASE)
		return SC_ERROR_WRONG_CARD;

	r = sc_pkcs15_bind_internal(p15card, aid);
	LOG_TEST_RET(p15card->card->ctx, r, "PKCS#15 bind failed");
	p15card->ops.parse_df = srbeid2_parse_df;

	/* Hide the CAN from PKCS#11; the driver uses it for PACE. */
	if (sc_pkcs15_find_pin_by_reference(p15card, NULL, SC_PACE_PIN_ID_CAN, &can) == SC_SUCCESS)
		can->type &= ~SC_PKCS15_TYPE_AUTH_PIN;
	return SC_SUCCESS;
}
