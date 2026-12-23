package com.example.data

import android.content.Context
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.data.db.ConnectionLogEntity
import com.example.data.db.FirewallDatabase
import com.example.data.db.FirewallRuleEntity
import com.example.data.logging.ConnectionLogger
import com.example.engine.RuleAction
import com.example.engine.RuleTargetType
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class FirewallDatabaseRobolectricTest {

    private lateinit var db: FirewallDatabase

    @Before
    fun setUp() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        db = Room.inMemoryDatabaseBuilder(context, FirewallDatabase::class.java)
            .allowMainThreadQueries()
            .build()
    }

    @After
    fun tearDown() {
        db.close()
    }

    @Test
    fun `rule CRUD and transactional reordering persist correct priority order`() = runTest {
        val dao = db.ruleDao()
        val id1 = dao.insert(
            FirewallRuleEntity(
                name = "Rule A",
                targetType = RuleTargetType.IP.name,
                targetValue = "1.1.1.1",
                action = RuleAction.ALLOW.name,
                priority = 0,
            )
        )
        val id2 = dao.insert(
            FirewallRuleEntity(
                name = "Rule B",
                targetType = RuleTargetType.DOMAIN.name,
                targetValue = ".ads.example",
                action = RuleAction.BLOCK.name,
                priority = 1,
            )
        )

        dao.moveRule(id2, delta = -1)
        val ordered = dao.observeAll().first()
        assertEquals(listOf(id2, id1), ordered.map { it.id })
        assertEquals(listOf(0, 1), ordered.map { it.priority })
    }

    @Test
    fun `log filtering by action, app, domain, IP, and time range returns expected rows`() = runTest {
        val logDao = db.logDao()
        val now = 1_700_000_000_000L
        logDao.insertAll(
            listOf(
                ConnectionLogEntity(
                    timestampMs = now - 60_000L,
                    packageName = "com.alpha.app",
                    appLabel = "Alpha",
                    uid = 1001,
                    destinationIp = "203.0.113.10",
                    domain = "ads.tracker.net",
                    port = 443,
                    protocol = "TCP",
                    action = "BLOCK",
                    matchedRuleId = 1L,
                    matchedRuleName = "Block Trackers",
                    reason = "Blocked by #1 DOMAIN .tracker.net",
                ),
                ConnectionLogEntity(
                    timestampMs = now - 30_000L,
                    packageName = "com.beta.app",
                    appLabel = "Beta",
                    uid = 1002,
                    destinationIp = "192.168.1.25",
                    domain = "lan.local",
                    port = 80,
                    protocol = "TCP",
                    action = "ALLOW",
                    matchedRuleId = 2L,
                    matchedRuleName = "Allow LAN",
                    reason = "Allowed by #2 CIDR 192.168.0.0/16",
                ),
            )
        )

        val blockedOnly = logDao.observeFiltered(action = "BLOCK").first()
        assertEquals(1, blockedOnly.size)
        assertEquals("com.alpha.app", blockedOnly.first().packageName)

        val byDomain = logDao.observeFiltered(domainFilter = "tracker").first()
        assertEquals(1, byDomain.size)

        val byIpAndTime = logDao.observeFiltered(ipFilter = "192.168.", sinceMs = now - 45_000L).first()
        assertEquals(1, byIpAndTime.size)
        assertEquals("com.beta.app", byIpAndTime.first().packageName)
    }

    @Test
    fun `log rotation deletes expired rows and caps remaining entries`() = runTest {
        val logDao = db.logDao()
        val now = 1_700_000_000_000L
        val eightDaysMs = 8 * 86_400_000L

        val entries = buildList {
            // 2 expired entries (8 days old)
            add(sampleLog(now - eightDaysMs, "1.1.1.1"))
            add(sampleLog(now - eightDaysMs - 1_000L, "1.1.1.2"))
            // 5 recent entries
            for (i in 1..5) {
                add(sampleLog(now - (i * 1_000L), "10.0.0.$i"))
            }
        }
        logDao.insertAll(entries)
        assertEquals(7, logDao.count())

        val logger = ConnectionLogger(
            logDao = logDao,
            maxEntriesProvider = { 3 },
            maxAgeDaysProvider = { 7 },
            ioDispatcher = StandardTestDispatcher(testScheduler),
            clockMs = { now },
        )
        val result = logger.rotateNow(maxEntries = 3, maxAgeDays = 7)
        assertEquals(2, result.deletedByAge)
        assertEquals(2, result.deletedByCap)
        assertEquals(3, result.remainingCount)
        assertEquals(3, logDao.count())
    }

    private fun sampleLog(ts: Long, ip: String) = ConnectionLogEntity(
        timestampMs = ts,
        packageName = "com.test.app",
        appLabel = "Test",
        uid = 1000,
        destinationIp = ip,
        domain = "",
        port = 443,
        protocol = "TCP",
        action = "ALLOW",
        matchedRuleId = null,
        matchedRuleName = null,
        reason = "Default policy",
    )
}
