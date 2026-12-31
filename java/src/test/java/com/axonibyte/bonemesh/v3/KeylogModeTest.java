/*
 * Copyright (c) 2026 Axonibyte Innovations, LLC
 *
 *   Licensed under the Blue Oak Model License 1.0.0.
 *   See LICENSE for the full terms.
 */

package com.axonibyte.bonemesh.v3;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

// The key log holds session keys, so a node that creates it makes it its owner's
// alone: mode 0600 (security.md §8).
//
// The umask must be permissive for this to mean anything, or a creation mode of
// 0666 would pass on a machine whose umask is 077. Java cannot set its own umask,
// so the write runs in a child JVM started under `umask 000`, through main below.
// The child also creates a control file with no requested mode, which must come
// out 0666: that proves the umask really was 000, so the test cannot pass
// because the staging failed. Not on Windows, which has no POSIX file mode.
@DisabledOnOs(OS.WINDOWS)
class KeylogModeTest {

  // The child: args[0] is the key log to write, args[1] the control file.
  public static void main(String[] args) throws Exception {
    Node.appendKeylog(Path.of(args[0]), "BMX3_I2R_TRAFFIC_0 00 00\n");
    Files.createFile(Path.of(args[1]));
  }

  @Test void keylogIsCreatedOwnerOnly(@TempDir Path dir) throws Exception {
    Path keylog = dir.resolve("keys.log");
    Path control = dir.resolve("control");
    String java = Path.of(System.getProperty("java.home"), "bin", "java").toString();
    Process child = new ProcessBuilder("sh", "-c",
        "umask 000 && exec \"$0\" -cp \"$1\" com.axonibyte.bonemesh.v3.KeylogModeTest \"$2\" \"$3\"",
        java, System.getProperty("java.class.path"), keylog.toString(), control.toString())
        .redirectErrorStream(true).start();
    String out = new String(child.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
    assertEquals(0, child.waitFor(), "the child JVM failed: " + out);

    assertEquals("rw-rw-rw-", PosixFilePermissions.toString(Files.getPosixFilePermissions(control)),
        "the child's umask was not 000, so the mode below proves nothing");
    assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(keylog)),
        "key log creation mode");
    assertTrue(Files.size(keylog) > 0, "the key log was created but nothing was written to it");
  }
}
