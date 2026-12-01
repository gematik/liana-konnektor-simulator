/*
 * Copyright 2026 gematik GmbH
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * *******
 *
 * For additional notes and disclaimer from gematik and in case of changes by gematik find details in the "Readme" file.
 */
package de.gematik.liana.kern.card;

import java.time.LocalDate;

/**
 * What TUC_KON_001 step 2c reads from the card on insertion: CARD.TYPE, CARD.ICCSN,
 * CARD.CARDVERSION, CARD.CARDHOLDERNAME, CARD.KVNR (eGK only), CARD.CERTEXPIRATIONDATE. Unreadable
 * values are {@code null}.
 *
 * <p>{@code ik}: Institutionskennzeichen of the insurer from the OU of C.CH.AUT (gemSpec_PKI
 * Tab_PKI_232, eGK only), not an attribute of CM_CARD_LIST; for the Admin API and the Control
 * Center (LIANA-222).
 */
public record CardData(
    CardType type,
    String iccsn,
    CardVersion version,
    String cardHolderName,
    String kvnr,
    LocalDate certExpirationDate,
    String ik) {

  public CardData(
      CardType type,
      String iccsn,
      CardVersion version,
      String cardHolderName,
      String kvnr,
      LocalDate certExpirationDate) {
    this(type, iccsn, version, cardHolderName, kvnr, certExpirationDate, null);
  }

  /** Unrecognized or unreadable card (TUC_KON_001: step 3 with CardType=UNKNOWN). */
  public static final CardData UNKNOWN =
      new CardData(CardType.UNKNOWN, null, null, null, null, null);
}
