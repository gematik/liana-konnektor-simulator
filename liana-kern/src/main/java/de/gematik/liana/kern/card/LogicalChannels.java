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

import de.gematik.liana.kern.error.ConnectorError;
import de.gematik.liana.kern.terminal.CardTerminal;
import de.gematik.liana.kern.terminal.LogicalChannelTerminal;
import de.gematik.liana.kern.terminal.TerminalRegistry;
import java.io.IOException;
import java.util.HexFormat;
import java.util.Optional;

/**
 * Opens and closes logical channels of a card with MANAGE CHANNEL (gemSpec_COS 14.9.8), e.g. the
 * dedicated HBA channel of the Komfortsignatur (A_18597, LIANA-219).
 */
public final class LogicalChannels {

  private static final System.Logger LOG = System.getLogger(LogicalChannels.class.getName());

  private static final HexFormat HEX = HexFormat.of().withUpperCase();

  /** MANAGE CHANNEL open, the COS chooses the channel number (CosT_42a). */
  private static final byte[] OPEN = HEX.parseHex("0070000001");

  /** MANAGE CHANNEL close the channel in CLA (gemSpec_COS 14.9.8). */
  private static final byte[] CLOSE = HEX.parseHex("00708000");

  private final TerminalRegistry terminals;

  public LogicalChannels(TerminalRegistry terminals) {
    this.terminals = terminals;
  }

  /**
   * Opens a channel on {@code card} and returns the card on it. Empty if the card opens none, e.g.
   * {@code 6981} when no channel is free or the card has only the basic channel; the reason goes to
   * the log.
   */
  public Optional<CardObject> open(CardObject card) {
    CardTerminal terminal =
        terminals
            .terminal(card.ctId())
            .orElseThrow(() -> ConnectorError.CT_ACCESS.exception(card.ctId()));
    byte[] response;
    try {
      response = terminal.transmit(card.slotNo(), OPEN);
    } catch (IOException e) {
      throw TerminalErrors.of(card, "MANAGE CHANNEL", e);
    }
    int n = response.length;
    if (n == 3 && response[1] == (byte) 0x90 && response[2] == 0x00) {
      int channel = response[0];
      if (channel >= 1 && channel <= 3) {
        return Optional.of(card.onChannel(channel));
      }
    }
    LOG.log(
        System.Logger.Level.WARNING,
        "{0}/{1}: MANAGE CHANNEL → {2}, kein logischer Kanal (LIANA-219)",
        card.ctId(),
        card.slotNo(),
        HEX.formatHex(response));
    return Optional.empty();
  }

  /**
   * Closes the channel of {@code card}; its security states are gone with it. Like {@link
   * CardSignature#leave}, reports no error: without card or CT there is no channel left.
   */
  public void close(CardObject card) {
    if (card.logicalChannel() == 0) {
      return;
    }
    terminals
        .terminal(card.ctId())
        .ifPresent(
            terminal -> {
              try {
                new LogicalChannelTerminal(terminal, card.logicalChannel())
                    .transmit(card.slotNo(), CLOSE);
              } catch (IOException | RuntimeException e) {
                // nothing to close
              }
            });
  }
}
