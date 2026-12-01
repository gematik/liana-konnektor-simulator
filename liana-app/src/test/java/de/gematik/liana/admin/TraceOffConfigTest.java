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
package de.gematik.liana.admin;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;

import de.gematik.liana.TestPorts;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.QuarkusTestProfile;
import io.quarkus.test.junit.TestProfile;
import io.restassured.response.ValidatableResponse;
import jakarta.inject.Inject;
import java.util.Map;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** LIANA-225: channels switched off by configuration, from the start and after a reset. */
@QuarkusTest
@TestProfile(TraceOffConfigTest.Profile.class)
class TraceOffConfigTest {

  public static class Profile implements QuarkusTestProfile {
    @Override
    public Map<String, String> getConfigOverrides() {
      return TestPorts.config(
          "liana.trace.channels.kt", "false", "liana.trace.channels.cetp", "false");
    }
  }

  @Inject AdminServer admin;

  @Test
  @DisplayName(
      "LIANA-225: liana.trace.channels kt und cetp aus beim Start; PUT schaltet zur Laufzeit, "
          + "POST /admin/reset stellt den konfigurierten Zustand her")
  void startLaufzeitReset() {
    configured(trace());

    switchChannel("kt:KT-01", true);
    switchChannel("konnektor", false);
    trace()
        .body("routes.find { it.id == 'kt:KT-01' }.on", equalTo(true))
        .body("routes.find { it.id == 'konnektor' }.on", equalTo(false));

    given().port(admin.port()).post("/admin/reset").then().statusCode(200);
    configured(trace());
  }

  private void configured(ValidatableResponse trace) {
    trace
        .body("routes.find { it.id == 'kt:KT-01' }.on", equalTo(false))
        .body("routes.find { it.id == 'cetp' }.on", equalTo(false))
        .body("routes.find { it.id == 'konnektor' }.on", equalTo(true))
        .body("routes.find { it.id == 'management' }.on", equalTo(true));
  }

  private ValidatableResponse trace() {
    return given().port(admin.port()).get("/admin/trace").then().statusCode(200);
  }

  private void switchChannel(String id, boolean on) {
    given()
        .port(admin.port())
        .contentType("application/json")
        .body("{\"on\": " + on + "}")
        .put("/admin/trace/channels/" + id)
        .then()
        .statusCode(200);
  }
}
