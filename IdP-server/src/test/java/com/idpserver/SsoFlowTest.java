package com.idpserver;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.web.util.UriComponentsBuilder;

import java.net.InetSocketAddress;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * database/ 스크립트로 초기화한 MySQL 이 필요하다.
 */
@SpringBootTest
@AutoConfigureMockMvc
class SsoFlowTest {

    private static final String LOGIN_PAGE = "http://localhost:8444/login";
    private static final String CALLBACK = "https://oauth.pstmn.io/v1/callback";
    private static final String CLIENT_ID = "web-app";
    private static final String CLIENT_SECRET = "T4h1sIsMyV3ryL0ngAndS3cur3Cl1entS3cr3tP@ssw0rd!";

    @Autowired
    private MockMvc mvc;

    @Autowired
    private JwtDecoder jwtDecoder;

    private final ObjectMapper objectMapper = new ObjectMapper();
    private final BlockingQueue<String> logoutRequests = new LinkedBlockingQueue<>();
    private HttpServer relyingParty;

    @BeforeEach
    void startRelyingParty() throws Exception {
        relyingParty = HttpServer.create(new InetSocketAddress("localhost", 7555), 0);
        relyingParty.createContext("/logout", exchange -> {
            logoutRequests.add(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            exchange.sendResponseHeaders(200, -1);
            exchange.close();
        });
        relyingParty.start();
    }

    @AfterEach
    void stopRelyingParty() {
        relyingParty.stop(0);
    }

    @Test
    void 로그인하지_않은_인가_요청은_로그인_화면으로_보낸다() throws Exception {
        mvc.perform(authorize(new MockHttpSession()))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl(LOGIN_PAGE));
    }

    @Test
    void 로그인하면_원래_요청한_인가_주소를_돌려준다() throws Exception {
        MockHttpSession session = new MockHttpSession();
        mvc.perform(authorize(session));

        String body = login(session).getResponse().getContentAsString();

        assertThat(objectMapper.readTree(body).get("redirectUrl").asText()).contains("/oauth2/authorize", "client_id=" + CLIENT_ID);
    }

    @Test
    void 인가_코드로_토큰을_발급받는다() throws Exception {
        MockHttpSession session = sessionOf(login(new MockHttpSession()));

        JsonNode tokens = issueTokens(session);
        Jwt idToken = jwtDecoder.decode(tokens.get("id_token").asText());

        assertThat(tokens.hasNonNull("access_token")).isTrue();
        assertThat(tokens.hasNonNull("refresh_token")).isTrue();
        assertThat(idToken.getSubject()).isEqualTo("admin");
        assertThat(idToken.getClaimAsString("sid")).isNotBlank();
    }

    @Test
    void 로그아웃하면_IdP_세션이_끝나고_다른_서비스에_알린다() throws Exception {
        MockHttpSession session = sessionOf(login(new MockHttpSession()));
        String idToken = issueTokens(session).get("id_token").asText();

        mvc.perform(get("/connect/logout").session(session)
                        .queryParam("id_token_hint", idToken)
                        .queryParam("post_logout_redirect_uri", "https://google.com")
                        .queryParam("state", "xyz"))
                .andExpect(redirectedUrl("https://google.com?state=xyz"));

        assertThat(session.isInvalid()).isTrue();

        String body = logoutRequests.poll(5, TimeUnit.SECONDS);
        assertThat(body).startsWith("logout_token=");
        Jwt logoutToken = jwtDecoder.decode(body.substring("logout_token=".length()));
        assertThat(logoutToken.getSubject()).isEqualTo("admin");
        assertThat(logoutToken.getClaimAsString("sid")).isEqualTo(jwtDecoder.decode(idToken).getClaimAsString("sid"));
    }

    private MockHttpServletRequestBuilder authorize(MockHttpSession session) {
        return get("/oauth2/authorize").session(session)
                .accept(MediaType.TEXT_HTML)
                .queryParam("response_type", "code")
                .queryParam("client_id", CLIENT_ID)
                .queryParam("scope", "openid")
                .queryParam("redirect_uri", CALLBACK)
                .queryParam("state", "abc");
    }

    private MvcResult login(MockHttpSession session) throws Exception {
        return mvc.perform(post("/login").session(session)
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .param("username", "admin")
                        .param("password", "password"))
                .andExpect(status().isOk())
                .andReturn();
    }

    // 로그인하면 세션이 새로 만들어진다 (세션 고정 방지)
    private MockHttpSession sessionOf(MvcResult result) {
        return (MockHttpSession) result.getRequest().getSession(false);
    }

    private JsonNode issueTokens(MockHttpSession session) throws Exception {
        String location = mvc.perform(authorize(session))
                .andExpect(status().is3xxRedirection())
                .andReturn().getResponse().getRedirectedUrl();
        assertThat(location).startsWith(CALLBACK);
        String code = UriComponentsBuilder.fromUriString(location).build().getQueryParams().getFirst("code");

        HttpHeaders headers = new HttpHeaders();
        headers.setBasicAuth(CLIENT_ID, URLEncoder.encode(CLIENT_SECRET, StandardCharsets.UTF_8));
        String body = mvc.perform(post("/oauth2/token").headers(headers)
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .param("grant_type", "authorization_code")
                        .param("code", code)
                        .param("redirect_uri", CALLBACK))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        return objectMapper.readTree(body);
    }
}
