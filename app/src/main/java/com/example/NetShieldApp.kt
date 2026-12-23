package com.example

import android.app.Application
import com.example.data.repository.FirewallRepository

/** Application entry point owning the single process-wide [FirewallRepository]. */
class NetShieldApp : Application() {
    val repository: FirewallRepository by lazy { FirewallRepository(this) }
}
