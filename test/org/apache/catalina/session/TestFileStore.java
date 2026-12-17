/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.catalina.session;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import org.junit.After;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;

import org.apache.catalina.Manager;
import org.apache.catalina.Session;
import org.apache.tomcat.unittest.TesterContext;
import org.apache.tomcat.unittest.TesterServletContext;
import org.apache.tomcat.util.http.fileupload.FileUtils;

/**
 * Confirms that {@link FileStore} only ever operates on session files that are
 * genuinely located inside its storage directory.
 */
public class TestFileStore {

    private static final String STORAGE_DIR_NAME = "SESS_TEMP_TFS";

    private static final String OUTSIDE_SESSION_ID = "outside";
    private static final String VALID_SESSION_ID = "tmp1";

    private final Manager manager = new StandardManager();

    private File base;
    private File storageDir;
    private File outsideSessionFile;
    private File validSessionFile;
    private FileStore fileStore;


    @Before
    public void setUp() throws Exception {
        base = Files.createTempDirectory("TestFileStore").toFile();

        storageDir = new File(base, STORAGE_DIR_NAME);
        Assert.assertTrue(storageDir.mkdir());

        TesterContext testerContext = new TesterContext();
        testerContext.setServletContext(new TesterServletContext());
        manager.setContext(testerContext);

        outsideSessionFile = new File(base, OUTSIDE_SESSION_ID + ".session");
        Assert.assertTrue(outsideSessionFile.createNewFile());

        fileStore = new FileStore();
        fileStore.setManager(manager);
        fileStore.setDirectory(storageDir.getAbsolutePath());
        fileStore.save(createSession(VALID_SESSION_ID));
        validSessionFile = new File(storageDir, VALID_SESSION_ID + ".session");
        Assert.assertTrue(validSessionFile.isFile());
    }


    @After
    public void tearDown() throws IOException {
        if (base != null && base.exists()) {
            FileUtils.deleteDirectory(base);
        }
    }


    private Session createSession(String id) {
        StandardSession session = new StandardSession(manager);
        session.setValid(true);
        session.setCreationTime(System.currentTimeMillis());
        session.setMaxInactiveInterval(60);
        session.setId(id, false);
        return session;
    }


    /**
     * Sessions that really are inside the storage directory must still be
     * loaded and removed.
     */
    @Test
    public void testSessionInsideStorageDirectory() throws Exception {
        Assert.assertNotNull(fileStore.load(VALID_SESSION_ID));

        fileStore.remove(VALID_SESSION_ID);
        Assert.assertFalse("Session file inside the storage directory was not removed",
                validSessionFile.exists());
    }


    /**
     * CVE-2022-23181: the location of a session file is checked using its
     * canonical path. The File that is then used to read, write or delete the
     * session must be the canonical File that was checked rather than the
     * original path, else replacing a symbolic link in the original path
     * between the check and the use redirects the I/O outside the storage
     * directory.
     */
    @Test
    public void testSymbolicLinkReplacedAfterCheck() throws Exception {
        File targetSessionFile = new File(storageDir, "target.session");
        Assert.assertTrue(targetSessionFile.createNewFile());
        Path link = new File(storageDir, "link.session").toPath();
        Files.createSymbolicLink(link, targetSessionFile.toPath());

        // The link points inside the storage directory so the check passes
        Method fileMethod = FileStore.class.getDeclaredMethod("file", String.class);
        fileMethod.setAccessible(true);
        File checked = (File) fileMethod.invoke(fileStore, "link");
        Assert.assertNotNull(checked);

        // A local attacker replaces the link after the check
        Files.delete(link);
        Files.createSymbolicLink(link, outsideSessionFile.toPath());

        // Use the checked File the same way FileStore.save() does
        try (FileOutputStream fos = new FileOutputStream(checked.getAbsolutePath())) {
            fos.write("session".getBytes(StandardCharsets.ISO_8859_1));
        }

        Assert.assertEquals("Session data was written outside the storage directory",
                0, outsideSessionFile.length());
        Assert.assertTrue("Session data was not written to the checked location",
                targetSessionFile.length() > 0);
    }


    /**
     * CVE-2022-23181: the same race against FileStore.remove(). The checked
     * File is the one that must be deleted, not whatever the original path
     * resolves to once a symbolic link in it has been replaced.
     */
    @Test
    public void testSymbolicLinkReplacedAfterCheckForDelete() throws Exception {
        File targetSessionFile = new File(storageDir, "target.session");
        Assert.assertTrue(targetSessionFile.createNewFile());
        File linkDir = new File(storageDir, "linkdir");
        Files.createSymbolicLink(linkDir.toPath(), storageDir.toPath());

        // linkdir/target resolves to a file inside the storage directory
        Method fileMethod = FileStore.class.getDeclaredMethod("file", String.class);
        fileMethod.setAccessible(true);
        File checked = (File) fileMethod.invoke(fileStore, "linkdir" + File.separator + "target");
        Assert.assertNotNull(checked);

        // A local attacker re-points the directory link outside of the storage
        // directory after the check
        Files.delete(linkDir.toPath());
        Files.createSymbolicLink(linkDir.toPath(), base.toPath());
        File outsideTarget = new File(base, "target.session");
        Assert.assertTrue(outsideTarget.createNewFile());

        // Use the checked File the same way FileStore.remove() does
        if (checked.exists()) {
            Assert.assertTrue(checked.delete());
        }

        Assert.assertTrue("A file outside the storage directory was deleted",
                outsideTarget.exists());
        Assert.assertFalse("The checked session file was not deleted",
                targetSessionFile.exists());
    }
}
