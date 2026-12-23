package com.example.data.db

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase

@Database(
    entities = [
        FirewallRuleEntity::class,
        ConnectionLogEntity::class,
    ],
    version = 1,
    exportSchema = false,
)
abstract class FirewallDatabase : RoomDatabase() {
    abstract fun ruleDao(): FirewallRuleDao
    abstract fun logDao(): ConnectionLogDao

    companion object {
        private const val DB_NAME = "netshield_firewall.db"

        @Volatile
        private var instance: FirewallDatabase? = null

        fun getInstance(context: Context): FirewallDatabase =
            instance ?: synchronized(this) {
                instance ?: Room.databaseBuilder(
                    context.applicationContext,
                    FirewallDatabase::class.java,
                    DB_NAME,
                )
                    .fallbackToDestructiveMigration(dropAllTables = true)
                    .build()
                    .also { instance = it }
            }
    }
}
