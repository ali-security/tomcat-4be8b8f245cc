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
package org.apache.catalina.authenticator;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Session;
import org.apache.catalina.session.StandardSession;

/*
 * The URL of the saved request is used as the redirect location once FORM
 * authentication succeeds. It must never be a protocol relative URL that would
 * redirect the user to a different host.
 */
public class TestFormAuthenticatorSavedRequestURL {

    @Test
    public void testNormalURI() {
        Assert.assertEquals("/app/page?a=b", doTest("/app/page", "a=b"));
    }

    @Test
    public void testDoubleSlash() {
        Assert.assertEquals("/evil.example.com/page", doTest("//evil.example.com/page", null));
    }

    @Test
    public void testManySlashes() {
        Assert.assertEquals("/evil.example.com/page?a=b", doTest("////evil.example.com/page", "a=b"));
    }

    @Test
    public void testSlashBackslash() {
        Assert.assertEquals("/evil.example.com/page", doTest("/\\evil.example.com/page", null));
    }


    private String doTest(String requestURI, String queryString) {
        SavedRequest saved = new SavedRequest();
        saved.setRequestURI(requestURI);
        saved.setQueryString(queryString);

        Session session = new StandardSession(null);
        session.setNote(Constants.FORM_REQUEST_NOTE, saved);

        return new FormAuthenticator().savedRequestURL(session);
    }
}
