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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import de.gematik.liana.kern.terminal.CardTerminal;
import de.gematik.liana.kern.terminal.SlotListener;
import de.gematik.liana.kern.terminal.TerminalRegistry;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class LogicalChannelsTest {

  private static final HexFormat HEX = HexFormat.of().withUpperCase();

  private static final CardObject HBA =
      new CardObject(
          "CH-HBA",
          "KT-01",
          3,
          Instant.EPOCH,
          new CardData(CardType.HBA, "80276883110000000001", null, null, null, null));

  /** Answers MANAGE CHANNEL open with {@code open}, everything else with 9000. */
  private static final class Card implements CardTerminal {
    final List<String> commands = new ArrayList<>();
    final String open;

    Card(String open) {
      this.open = open;
    }

    @Override
    public String id() {
      return "KT-01";
    }

    @Override
    public int slots() {
      return 4;
    }

    @Override
    public void addSlotListener(SlotListener listener) {}

    @Override
    public boolean cardPresent(int slot) {
      return true;
    }

    @Override
    public byte[] reset(int slot) {
      return new byte[0];
    }

    @Override
    public byte[] transmit(int slot, byte[] commandApdu) {
      String command = HEX.formatHex(commandApdu);
      commands.add(command);
      return HEX.parseHex(command.equals("0070000001") ? open : "9000");
    }
  }

  @Test
  @DisplayName(
      "A_18597 gemSpec_COS CosT_42a: MANAGE CHANNEL öffnet einen Kanal, die Karte nennt ihn; Schließen "
          + "mit der Kanalnummer in der CLA")
  void openAndClose() {
    Card card = new Card("019000");
    LogicalChannels channels = new LogicalChannels(new TerminalRegistry(List.of(card)));

    CardObject comfort = channels.open(HBA).orElseThrow();
    assertEquals(1, comfort.logicalChannel());
    assertEquals(HBA.cardHandle(), comfort.cardHandle());
    channels.close(comfort);

    assertEquals(List.of("0070000001", "01708000"), card.commands);
  }

  @Test
  @DisplayName(
      "LIANA-219 AC #7: 6981 (kein Kanal frei oder nur der Basiskanal) – kein Kanal, der Aufrufer bleibt auf "
          + "dem Basiskanal; Schließen des Basiskanals sendet nichts")
  void noChannel() {
    Card card = new Card("6981");
    LogicalChannels channels = new LogicalChannels(new TerminalRegistry(List.of(card)));

    assertTrue(channels.open(HBA).isEmpty());
    channels.close(HBA);

    assertEquals(List.of("0070000001"), card.commands);
  }
}
