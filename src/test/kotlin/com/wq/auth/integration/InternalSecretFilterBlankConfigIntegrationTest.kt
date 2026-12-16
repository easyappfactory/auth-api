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
import org.springframework.test.web.servlet.MockMvc
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.status

@SpringBootTest(
    properties = [
        "app.internal.secret=",
        "INTERNAL_API_SECRET=",
        "INTERNAL_LOGGING_SECRET=test-logging-secret",
        "SECURITY_ALERT_CHAT_WEBHOOK_URL=",
        "spring.datasource.url=jdbc:h2:mem:blank-internal-secret-test;DB_CLOSE_DELAY=-1",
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
class InternalSecretFilterBlankConfigIntegrationTest {

    @Autowired lateinit var mockMvc: MockMvc
    @Autowired lateinit var memberRepository: MemberRepository
    @Autowired lateinit var authProviderRepository: AuthProviderRepository

    @Test
    fun `empty configured secret rejects an empty header`() {
        val member = createMember()

        mockMvc.perform(
            get("/internal-api/v1/members/{userId}", member.opaqueId)
                .header("X-Internal-Secret", "")
        ).andExpect(status().isForbidden)
    }

    @Test
    fun `empty configured secret rejects a missing header`() {
        val member = createMember()

        mockMvc.perform(get("/internal-api/v1/members/{userId}", member.opaqueId))
            .andExpect(status().isForbidden)
    }

    private fun createMember(): MemberEntity {
        val member = memberRepository.save(
            MemberEntity.createSocialMember(
                nickname = "Blank Secret Test",
                primaryEmail = "blank-secret@example.com",
            )
        )
        authProviderRepository.save(
            AuthProviderEntity.createEmailProvider(member, member.primaryEmail!!)
        )
        return member
    }
}
