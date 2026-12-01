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

import java.io.IOException;
import java.time.Duration;

/**
 * {@code terminal} on logical channel {@code channel} (1 to 3) of every card: puts the channel
 * number into b2 b1 of the CLA byte of each command and of the PIN command's header (gemSpec_COS
 * CosT_760, channel numbers below four). SICCT copies the header's CLA into the command template. A
 * command under secure messaging needs the channel before it is wrapped, because the MAC covers the
 * CLA ({@link #withChannel}); wrapping keeps the bits ({@code 01} becomes {@code 0D}).
 *
 * <p>Opening and closing the channel (MANAGE CHANNEL, gemSpec_COS 14.9.8) is up to the caller;
 * reset and everything else pass through. A reset closes all channels of the card.
 */
public final class LogicalChannelTerminal implements CardTerminal {

  private final CardTerminal terminal;
  private final int channel;

  public LogicalChannelTerminal(CardTerminal terminal, int channel) {
    if (channel < 1 || channel > 3) {
      throw new IllegalArgumentException("logischer Kanal 1 bis 3, nicht " + channel);
    }
    this.terminal = terminal;
    this.channel = channel;
  }

  /** {@code terminal} itself on the basic channel 0, otherwise wrapped. */
  public static CardTerminal on(CardTerminal terminal, int channel) {
    return channel == 0 ? terminal : new LogicalChannelTerminal(terminal, channel);
  }

  @Override
  public String id() {
    return terminal.id();
  }

  @Override
  public int slots() {
    return terminal.slots();
  }

  @Override
  public CardTerminalInfo info() {
    return terminal.info();
  }

  @Override
  public void addSlotListener(SlotListener listener) {
    terminal.addSlotListener(listener);
  }

  @Override
  public boolean cardPresent(int slot) {
    return terminal.cardPresent(slot);
  }

  @Override
  public byte[] reset(int slot) throws IOException {
    return terminal.reset(slot);
  }

  @Override
  public byte[] transmit(int slot, byte[] commandApdu) throws IOException {
    return terminal.transmit(slot, onChannel(commandApdu));
  }

  @Override
  public byte[] pinCommand(int slot, PinCommand command) throws IOException {
    return terminal.pinCommand(slot, command.withHeader(onChannel(command.header())));
  }

  @Override
  public boolean securePinEntry() {
    return terminal.securePinEntry();
  }

  @Override
  public boolean requestCard(int slot, String displayMessage, Duration wait) throws IOException {
    return terminal.requestCard(slot, displayMessage, wait);
  }

  @Override
  public boolean ejectCard(int slot, String displayMessage, Duration wait) throws IOException {
    return terminal.ejectCard(slot, displayMessage, wait);
  }

  private byte[] onChannel(byte[] command) {
    return withChannel(command, channel);
  }

  /** {@code command} with logical channel {@code channel} (0 to 3) in the CLA byte. */
  public static byte[] withChannel(byte[] command, int channel) {
    byte[] copy = command.clone();
    copy[0] = (byte) ((copy[0] & ~0x03) | channel);
    return copy;
  }
}
