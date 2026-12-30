package dev.netforge.netshift

import android.Manifest
import android.app.Activity
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.viewmodel.compose.viewModel
import dev.netforge.netshift.ui.*

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            val vm: NetShiftViewModel = viewModel()
            NetShiftRoot(vm, this)
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun NetShiftRoot(vm: NetShiftViewModel, activity: Activity) {
    var activeTab by remember { mutableStateOf(0) }
    var pendingProfileToConnect by remember { mutableStateOf<String?>(null) }
    val snackbarHostState = remember { SnackbarHostState() }
    val appVer = remember(activity) {
        try {
            activity.packageManager.getPackageInfo(activity.packageName, 0).versionName ?: "0.0.0"
        } catch (_: Throwable) {
            "0.0.0"
        }
    }

    val notifLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { }

    LaunchedEffect(Unit) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val perm = Manifest.permission.POST_NOTIFICATIONS
            if (ContextCompat.checkSelfPermission(activity, perm) != PackageManager.PERMISSION_GRANTED) {
                notifLauncher.launch(perm)
            }
        }
    }

    val vpnPermissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { res ->
        if (res.resultCode == Activity.RESULT_OK) {
            vm.startEngine(pendingProfileToConnect ?: vm.selectedProfile)
        } else {
            vm.showToast("VPN permission denied (you can switch VpnService OFF for Local Listener mode)")
        }
        pendingProfileToConnect = null
    }

    val exportBackupLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/json")
    ) { uri ->
        if (uri != null) {
            try {
                activity.contentResolver.openOutputStream(uri)?.use { out ->
                    out.write(vm.exportBackup().toByteArray(Charsets.UTF_8))
                }
                vm.showToast("Backup exported")
            } catch (e: Throwable) {
                vm.showToast("Export failed: ${e.message}")
            }
        }
    }

    val importBackupLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            try {
                val text = activity.contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() }
                if (!text.isNullOrBlank()) vm.importBackup(text)
            } catch (e: Throwable) {
                vm.showToast("Read failed: ${e.message}")
            }
        }
    }

    val requestConnect: (String) -> Unit = { profileName ->
        if (vm.useVpnService) {
            val prep = VpnService.prepare(activity)
            if (prep != null) {
                pendingProfileToConnect = profileName
                vpnPermissionLauncher.launch(prep)
            } else {
                vm.startEngine(profileName)
            }
        } else {
            vm.startEngine(profileName)
        }
    }

    LaunchedEffect(vm.toastMessage) {
        vm.toastMessage?.let { msg ->
            snackbarHostState.showSnackbar(msg, duration = SnackbarDuration.Short)
            vm.clearToast()
        }
    }

    NetShiftMobileTheme(vm.settings.theme) { p ->
        Scaffold(
            containerColor = p.bgRoot,
            snackbarHost = { SnackbarHost(snackbarHostState) },
            topBar = {
                TopAppBar(
                    title = {
                        Row(
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text("NetShift", fontWeight = FontWeight.Bold, color = p.textPrimary)
                            Text("v$appVer", color = p.textMuted, style = MaterialTheme.typography.labelMedium)
                        }
                    },
                    colors = TopAppBarDefaults.topAppBarColors(containerColor = p.bgSurface),
                    actions = {
                        Surface(
                            modifier = Modifier.padding(end = 14.dp),
                            color = (if (vm.status.running) p.success else p.textMuted).copy(alpha = 0.16f),
                            shape = MaterialTheme.shapes.small
                        ) {
                            Text(
                                text = when {
                                    vm.status.running && vm.status.vpnAttached -> "VPN ON"
                                    vm.status.running -> "127.0.0.1:${vm.localPort}"
                                    else -> "IDLE"
                                },
                                color = if (vm.status.running) p.success else p.textMuted,
                                style = MaterialTheme.typography.labelMedium,
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                            )
                        }
                    }
                )
            },
            bottomBar = {
                NavigationBar(containerColor = p.bgSurface) {
                    val navItems = listOf(
                        Triple(0, "Home", Icons.Rounded.Home),
                        Triple(1, "Profiles", Icons.Rounded.Layers),
                        Triple(2, "Rules", Icons.Rounded.Shield),
                        Triple(3, "Tools", Icons.Rounded.Tune)
                    )
                    navItems.forEach { (idx, label, icon) ->
                        NavigationBarItem(
                            selected = activeTab == idx,
                            onClick = { activeTab = idx },
                            icon = { Icon(icon, label) },
                            label = { Text(label) },
                            colors = NavigationBarItemDefaults.colors(
                                selectedIconColor = p.primary,
                                selectedTextColor = p.primary,
                                indicatorColor = p.primary.copy(alpha = 0.16f),
                                unselectedIconColor = p.textMuted,
                                unselectedTextColor = p.textMuted
                            )
                        )
                    }
                }
            }
        ) { padding ->
            Box(modifier = Modifier.fillMaxSize().padding(padding)) {
                when (activeTab) {
                    0 -> HomeScreen(vm, p, requestConnect)
                    1 -> ProfilesScreen(vm, p, requestConnect)
                    2 -> RulesScreen(vm, p)
                    else -> InspectorSettingsScreen(
                        vm = vm,
                        p = p,
                        onExportBackup = { exportBackupLauncher.launch("netshift-backup.json") },
                        onImportBackup = { importBackupLauncher.launch(arrayOf("application/json", "*/*")) }
                    )
                }
            }
        }
    }
}