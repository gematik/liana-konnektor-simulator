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
package de.gematik.liana.kern.terminal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class LogicalChannelTerminalTest {

  private static final HexFormat HEX = HexFormat.of().withUpperCase();

  /** Records the commands and PIN headers it receives, answers 9000. */
  static final class Recording implements CardTerminal {
    final List<String> commands = new ArrayList<>();

    @Override
    public String id() {
      return "KT-T";
    }

    @Override
    public int slots() {
      return 1;
    }

    @Override
    public void addSlotListener(SlotListener listener) {}

    @Override
    public boolean cardPresent(int slot) {
      return true;
    }

    @Override
    public byte[] reset(int slot) {
      commands.add("RESET");
      return new byte[0];
    }

    @Override
    public byte[] transmit(int slot, byte[] commandApdu) {
      commands.add(HEX.formatHex(commandApdu));
      return new byte[] {(byte) 0x90, 0x00};
    }

    @Override
    public byte[] pinCommand(int slot, PinCommand command) {
      commands.add("PIN " + HEX.formatHex(command.header()));
      return new byte[] {(byte) 0x90, 0x00};
    }
  }

  @Test
  @DisplayName(
      "gemSpec_COS CosT_760: Kanalnummer in b2 b1 der CLA – Klartext 00, Secure Messaging 0C, Verkettung 10, "
          + "proprietär 80; das übrige Kommando bleibt")
  void cla() throws Exception {
    Recording terminal = new Recording();
    CardTerminal channel = new LogicalChannelTerminal(terminal, 1);
    for (String command : List.of("00A4040C", "0C2A9E9A", "10860000", "80CA0100")) {
      channel.transmit(1, HEX.parseHex(command));
    }
    channel.reset(1);
    assertEquals(
        List.of("01A4040C", "0D2A9E9A", "11860000", "81CA0100", "RESET"), terminal.commands);
  }

  @Test
  @DisplayName(
      "TUC_KON_012 auf einem logischen Kanal: der Kopf des PIN-Kommandos trägt die Kanalnummer (SICCT übernimmt "
          + "die CLA ins Template)")
  void pinCommand() throws Exception {
    Recording terminal = new Recording();
    new LogicalChannelTerminal(terminal, 3)
        .pinCommand(1, PinCommand.verify(0x81, PinDialog.comfortQes()));
    assertEquals(List.of("PIN 03200081"), terminal.commands);
  }

  @Test
  @DisplayName("Basiskanal 0: das Terminal selbst, nur Kanäle 1 bis 3 werden umhüllt")
  void basicChannel() {
    Recording terminal = new Recording();
    assertSame(terminal, LogicalChannelTerminal.on(terminal, 0));
    assertThrows(IllegalArgumentException.class, () -> new LogicalChannelTerminal(terminal, 4));
  }
}
