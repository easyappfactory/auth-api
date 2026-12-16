package com.wq.auth.integration

import com.wq.auth.api.domain.auth.AuthProviderRepository
import com.wq.auth.api.domain.auth.entity.AuthProviderEntity
import com.wq.auth.api.domain.member.MemberRepository
import com.wq.auth.api.domain.member.entity.MemberEntity
import com.wq.auth.support.TestJwtKeys
import org.junit.jupiter.api.Test
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc
import org.springframework.http.MediaType
import org.springframework.test.web.servlet.MockMvc
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.content
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.status

@SpringBootTest(
    properties = [
        "INTERNAL_API_SECRET=test-internal-secret",
        "INTERNAL_LOGGING_SECRET=test-logging-secret",
        "SECURITY_ALERT_CHAT_WEBHOOK_URL=",
        "spring.datasource.url=jdbc:h2:mem:internal-member-test;DB_CLOSE_DELAY=-1",
        "spring.datasource.driver-class-name=org.h2.Driver",
        "spring.datasource.username=sa",
        "spring.datasource.password=",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.jpa.database-platform=org.hibernate.dialect.H2Dialect",
        "jwt.private-key=" + TestJwtKeys.PRIVATE_KEY_B64,
        "jwt.access-exp=15m",
        "jwt.refresh-exp=14d",
        "spring.mail.host=localhost",
        "spring.mail.port=25",
        "spring.mail.username=test",
        "spring.mail.password=test",
        "spring.mail.properties.mail.smtp.auth=false",
        "spring.mail.properties.mail.smtp.starttls.enable=false",
    ]
)
@AutoConfigureMockMvc
class InternalMemberControllerIntegrationTest {

    @Autowired lateinit var mockMvc: MockMvc
    @Autowired lateinit var memberRepository: MemberRepository
    @Autowired lateinit var authProviderRepository: AuthProviderRepository

    @Test
    fun `verified member response contains emailVerified true with exact internal contract`() {
        val member = createMember("verified@example.com", true)

        mockMvc.perform(
            get("/internal-api/v1/members/{userId}", member.opaqueId)
                .header("X-Internal-Secret", "test-internal-secret")
        )
            .andExpect(status().isOk)
            .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON))
            .andExpect(content().json(expectedResponse(member, true), true))
    }

    @Test
    fun `unverified member response contains emailVerified false with exact internal contract`() {
        val member = createMember("unverified@example.com", false)

        mockMvc.perform(
            get("/internal-api/v1/members/{userId}", member.opaqueId)
                .header("X-Internal-Secret", "test-internal-secret")
        )
            .andExpect(status().isOk)
            .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON))
            .andExpect(content().json(expectedResponse(member, false), true))
    }

    @Test
    fun `internal member route rejects missing and wrong secret`() {
        val member = createMember("guarded@example.com", true)

        mockMvc.perform(get("/internal-api/v1/members/{userId}", member.opaqueId))
            .andExpect(status().isForbidden)
        mockMvc.perform(
            get("/internal-api/v1/members/{userId}", member.opaqueId)
                .header("X-Internal-Secret", "wrong-secret")
        )
            .andExpect(status().isForbidden)
    }

    private fun createMember(email: String, verified: Boolean): MemberEntity {
        val member = memberRepository.save(
            MemberEntity.createSocialMember(
                nickname = if (verified) "Verified Member" else "Unverified Member",
                isEmailVerified = verified,
                primaryEmail = email,
            )
        )
        authProviderRepository.save(AuthProviderEntity.createEmailProvider(member, email))
        return member
    }

    private fun expectedResponse(member: MemberEntity, verified: Boolean): String = """
        {
          "success": true,
          "code": "SUCCESS",
          "message": "요청이 성공적으로 처리되었습니다.",
          "data": {
            "userId": "${member.opaqueId}",
            "email": "${member.primaryEmail}",
            "nickname": "${member.nickname}",
            "phoneNumber": null,
            "emailVerified": $verified
          }
        }
    """.trimIndent()
}
