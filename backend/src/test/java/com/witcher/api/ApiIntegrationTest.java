package com.witcher.api;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(properties = "spring.datasource.url=jdbc:h2:mem:witcher-test;MODE=PostgreSQL;DB_CLOSE_DELAY=-1")
@AutoConfigureMockMvc
class ApiIntegrationTest {

    @Autowired MockMvc mvc;
    @Autowired ObjectMapper mapper;

    private String register() throws Exception {
        String body = mvc.perform(post("/api/v1/devices").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"Test phone\",\"platform\":\"ANDROID\"}"))
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString();
        return mapper.readTree(body).get("deviceToken").asText();
    }

    @Test
    void fullScanFlowStoresOnlyRedactedContent() throws Exception {
        String token = register();
        String scan = mvc.perform(post("/api/v1/scans").header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"type\":\"TEXT\",\"content\":\"Share OTP 991122 now or your account will be blocked. Call 9876543210\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.verdict").value("HIGH_RISK"))
                .andExpect(header().string("Cache-Control", "no-store"))
                .andReturn().getResponse().getContentAsString();
        assertThat(scan).doesNotContain("991122").doesNotContain("9876543210");

        String history = mvc.perform(get("/api/v1/scans").header("Authorization", "Bearer " + token))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        JsonNode arr = mapper.readTree(history);
        assertThat(arr).hasSize(1);
        assertThat(history).doesNotContain("991122").doesNotContain("9876543210");

        mvc.perform(get("/api/v1/dashboard").header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.verdictCounts.HIGH_RISK").value(1));

        mvc.perform(delete("/api/v1/scans").header("Authorization", "Bearer " + token))
                .andExpect(jsonPath("$.deleted").value(1));
    }

    @Test
    void scanReturnsContainmentAndBlocklistDownloads() throws Exception {
        String token = register();
        mvc.perform(post("/api/v1/scans").header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"type\":\"URL\",\"content\":\"http://login.phish.test/verify\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.containment.threatContainable").value(true))
                .andExpect(jsonPath("$.containment.blockedHosts[0]").value("login.phish.test"));
        String list = mvc.perform(get("/api/v1/blocklist").header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(header().string("Content-Disposition", org.hamcrest.Matchers.containsString("witcher-blocklist.txt")))
                .andReturn().getResponse().getContentAsString();
        assertThat(list).contains("0.0.0.0 login.phish.test");
    }

    @Test
    void storeHistoryFalseKeepsNothing() throws Exception {
        String token = register();
        mvc.perform(post("/api/v1/scans").header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"type\":\"URL\",\"content\":\"https://example.com\",\"storeHistory\":false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.stored").value(false));
        mvc.perform(get("/api/v1/scans").header("Authorization", "Bearer " + token))
                .andExpect(jsonPath("$.length()").value(0));
    }

    @Test
    void devicesCannotSeeEachOthersScans() throws Exception {
        String a = register();
        String b = register();
        String body = mvc.perform(post("/api/v1/scans").header("Authorization", "Bearer " + a)
                        .contentType(MediaType.APPLICATION_JSON).content("{\"type\":\"URL\",\"content\":\"http://phish.test\"}"))
                .andReturn().getResponse().getContentAsString();
        String id = mapper.readTree(body).get("id").asText();
        mvc.perform(get("/api/v1/scans/" + id).header("Authorization", "Bearer " + b)).andExpect(status().isNotFound());
        mvc.perform(get("/api/v1/scans/" + id).header("Authorization", "Bearer " + a)).andExpect(status().isOk());
    }

    @Test
    void rejectsMissingOrBadTokens() throws Exception {
        mvc.perform(get("/api/v1/scans")).andExpect(status().isUnauthorized());
        mvc.perform(get("/api/v1/scans").header("Authorization", "Bearer wd_nope")).andExpect(status().isUnauthorized());
    }

    @Test
    void validatesInput() throws Exception {
        String token = register();
        mvc.perform(post("/api/v1/scans").header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"type\":\"TEXT\",\"content\":\"" + "a".repeat(10_001) + "\"}"))
                .andExpect(status().isBadRequest());
        mvc.perform(post("/api/v1/scans").header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON).content("{\"type\":\"EXE\",\"content\":\"x\"}"))
                .andExpect(status().isBadRequest());
        mvc.perform(post("/api/v1/scans").header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON).content("not json"))
                .andExpect(status().isBadRequest());
        mvc.perform(post("/api/v1/devices").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"<script>\",\"platform\":\"WEB\"}"))
                .andExpect(status().isBadRequest());
    }

    @Test
    void guidanceIsPublicAndOpenApiIsServed() throws Exception {
        mvc.perform(get("/api/v1/guidance/emergency"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].steps[1].link").value("tel:1930"));
        mvc.perform(get("/v3/api-docs")).andExpect(status().isOk());
        mvc.perform(get("/")).andExpect(header().exists("Content-Security-Policy"));
    }
}
