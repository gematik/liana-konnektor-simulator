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
package de.gematik.liana.trace;

import de.gematik.liana.config.LianaConfig;
import de.gematik.liana.crypto.OnlineTsl;
import de.gematik.liana.kern.trace.Traffic;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;

/**
 * The channels of the traffic push, each switchable at runtime (LIANA-195.05): every channel
 * reports through {@link #traffic(String)}, which asks per message whether the channel is on. At
 * startup the channels switched off in {@code liana.trace.channels} are off, all others on
 * (LIANA-225); switching is volatile like every change through the Admin API, {@code POST
 * /admin/reset} returns to the configured state.
 */
public final class TraceChannels {

  /** Konnektor interface, HTTP and HTTPS. */
  public static final String KONNEKTOR = "konnektor";

  /** Management port: KMS and CATS, not the Admin API. */
  public static final String MANAGEMENT = "management";

  /** KMS on its compatibility port ({@code liana.kms.port}). */
  public static final String KMS_PORT = "kms-port";

  /** Robot interface ({@code liana.robot.port}). */
  public static final String ROBOT = "robot";

  /** CETP to the Ereignissenken. */
  public static final String CETP = "cetp";

  /** VSDM online check: GetUpdateFlags at the UFS. */
  public static final String UFS = "ufs";

  /** Fetching the online TSL. */
  public static final String TSL = "tsl";

  private static final String TERMINAL = "kt:";
  private static final String CATS = "cats:";

  private final Traffic traffic;
  private final Set<String> configured;
  private final Set<String> off = ConcurrentHashMap.newKeySet();

  public TraceChannels(Traffic traffic) {
    this(traffic, Set.of());
  }

  /** {@code configured}: channel ids switched off at startup and after a reset. */
  public TraceChannels(Traffic traffic, Set<String> configured) {
    this.traffic = traffic;
    this.configured = Set.copyOf(configured);
    off.addAll(this.configured);
  }

  /** CATS on its own port for card terminal {@code ct}. */
  public static String cats(String ct) {
    return CATS + ct;
  }

  /** APDUs of a fake CT, SICCT of an eHealth CT. */
  public static String terminal(String ct) {
    return TERMINAL + ct;
  }

  /**
   * The switchable channels of a start with {@code config}, as {@code GET /admin/trace} lists them:
   * Konnektor, management and CETP always, the others only where their route exists.
   */
  public static Set<String> ids(LianaConfig config) {
    Set<String> ids = new TreeSet<>(List.of(KONNEKTOR, MANAGEMENT, CETP));
    config.kms().port().ifPresent(port -> ids.add(KMS_PORT));
    config.cats().terminals().orElse(List.of()).stream()
        .filter(cats -> cats.port().isPresent())
        .forEach(cats -> ids.add(cats(cats.terminal())));
    config.robot().port().ifPresent(port -> ids.add(ROBOT));
    if (config.vsdm().online().sources().orElse(List.of()).contains("ufs")
        && !config.vsdm().online().ufs().endpoints().orElse(List.of()).isEmpty()) {
      ids.add(UFS);
    }
    if (config.pki().tslOnline().mode() != OnlineTsl.Mode.OFF) {
      ids.add(TSL);
    }
    config.infrastructure().terminals().keySet().forEach(ct -> ids.add(terminal(ct)));
    return ids;
  }

  /**
   * The channels switched off by {@code liana.trace.channels} (LIANA-225): a fixed source by its
   * flag, {@code kt} and {@code cats} every such channel of this start.
   */
  public static Set<String> off(LianaConfig config) {
    LianaConfig.TraceChannelFlags flags = config.trace().channels();
    Set<String> off = new TreeSet<>();
    if (!flags.konnektor()) {
      off.add(KONNEKTOR);
    }
    if (!flags.management()) {
      off.add(MANAGEMENT);
    }
    if (!flags.kmsPort()) {
      off.add(KMS_PORT);
    }
    if (!flags.robot()) {
      off.add(ROBOT);
    }
    if (!flags.cetp()) {
      off.add(CETP);
    }
    if (!flags.ufs()) {
      off.add(UFS);
    }
    if (!flags.tsl()) {
      off.add(TSL);
    }
    for (String id : ids(config)) {
      if ((!flags.kt() && id.startsWith(TERMINAL)) || (!flags.cats() && id.startsWith(CATS))) {
        off.add(id);
      }
    }
    return off;
  }

  /** The traffic of {@code channel}. */
  public Traffic traffic(String channel) {
    return traffic.gated(() -> on(channel));
  }

  public boolean on(String channel) {
    return !off.contains(channel);
  }

  public void set(String channel, boolean on) {
    if (on) {
      off.remove(channel);
    } else {
      off.add(channel);
    }
  }

  /** The channels switched off, sorted. */
  public Set<String> off() {
    return new TreeSet<>(off);
  }

  /** Back to the start: the channels off by {@code liana.trace.channels}, all others on. */
  public void reset() {
    off.clear();
    off.addAll(configured);
  }
}
