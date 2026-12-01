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

import java.time.Instant;

/**
 * Entry in CM_CARD_LIST (TUC_KON_001): CARD.CARDHANDLE, CARD.CTID, CARD.SLOTNO, CARD.INSERTTIME and
 * the card data read on insertion (step 2c). For CardType UNKNOWN, {@code unknownReason} says why
 * the card was not readable or not recognized (LIANA-121), otherwise {@code null}; not an attribute
 * of the spec, only for log and Admin API.
 *
 * <p>{@code logicalChannel} addresses the card's commands, not an attribute of the spec either: 0
 * is the basic channel, as in CM_CARD_LIST; {@link #onChannel} gives the same card on another
 * logical channel, e.g. the Komfortsignatur channel of an HBA (A_18597, LIANA-219). {@link
 * CardSignature}, {@link TrustedChannels} and {@link PinVerification} honour it via {@link
 * de.gematik.liana.kern.terminal.LogicalChannelTerminal}.
 */
public record CardObject(
    String cardHandle,
    String ctId,
    int slotNo,
    Instant insertTime,
    CardData data,
    String unknownReason,
    int logicalChannel) {

  public CardObject(String cardHandle, String ctId, int slotNo, Instant insertTime, CardData data) {
    this(cardHandle, ctId, slotNo, insertTime, data, null);
  }

  public CardObject(
      String cardHandle,
      String ctId,
      int slotNo,
      Instant insertTime,
      CardData data,
      String unknownReason) {
    this(cardHandle, ctId, slotNo, insertTime, data, unknownReason, 0);
  }

  /** This card on logical channel {@code channel} (0 = basic channel). */
  public CardObject onChannel(int channel) {
    return new CardObject(cardHandle, ctId, slotNo, insertTime, data, unknownReason, channel);
  }
}
