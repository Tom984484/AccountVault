package com.muse.vault.ui

import android.widget.Toast
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import com.muse.vault.core.AuthState
import com.muse.vault.core.UiEvent
import com.muse.vault.ui.components.BrandMark
import com.muse.vault.ui.components.BrandTitle
import com.muse.vault.ui.screens.LoginScreen
import com.muse.vault.ui.screens.VaultScreen
import com.muse.vault.ui.theme.LocalMuseColors

@Composable
fun MuseVaultRoot(
    viewModel: VaultViewModel,
    locked: Boolean,
    onRequestUnlock: () -> Unit,
) {
    val auth by viewModel.auth.collectAsStateWithLifecycle()
    val navController = rememberNavController()
    val context = LocalContext.current

    LaunchedEffect(viewModel) {
        viewModel.events.collect { event ->
            when (event) {
                is UiEvent.Toast -> Toast.makeText(context, event.text, Toast.LENGTH_SHORT).show()
            }
        }
    }

    LaunchedEffect(auth) {
        val target = when (auth) {
            AuthState.Checking -> "splash"
            AuthState.LoggedOut -> "login"
            AuthState.LoggedIn -> "vault"
        }
        if (navController.currentBackStackEntry?.destination?.route != target) {
            navController.navigate(target) {
                popUpTo(navController.graph.id) { inclusive = true }
                launchSingleTop = true
            }
        }
    }

    val appLocked = locked && auth is AuthState.LoggedIn
    Box(modifier = Modifier.fillMaxSize()) {
        NavHost(
            navController = navController,
            startDestination = "splash",
            modifier = Modifier.fillMaxSize(),
        ) {
            composable("splash") { SplashScreen() }
            composable("login") { LoginScreen(viewModel) }
            composable("vault") { VaultScreen(viewModel = viewModel, appLocked = appLocked) }
        }
        if (appLocked) {
            AppLockOverlay(onRequestUnlock = onRequestUnlock)
        }
    }
}

@Composable
private fun SplashScreen() {
    val colors = LocalMuseColors.current
    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(colors.background),
        contentAlignment = Alignment.Center,
    ) {
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            BrandMark(size = 58.dp)
            Spacer(Modifier.height(16.dp))
            BrandTitle(
                primaryStyle = MaterialTheme.typography.headlineSmall,
                secondaryStyle = MaterialTheme.typography.titleSmall,
            )
            Spacer(Modifier.height(6.dp))
            Text(
                "正在恢复加密会话…",
                style = MaterialTheme.typography.bodySmall,
                color = colors.textSecondary,
            )
            Spacer(Modifier.height(20.dp))
            CircularProgressIndicator(
                modifier = Modifier.size(24.dp),
                color = colors.accent,
                strokeWidth = 2.5.dp,
            )
        }
    }
}

@Composable
private fun AppLockOverlay(onRequestUnlock: () -> Unit) {
    val colors = LocalMuseColors.current
    val interaction = remember { MutableInteractionSource() }
    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(colors.background)
            // 消费所有点击，防止锁屏遮罩下的内容被误触
            .clickable(
                interactionSource = interaction,
                indication = null,
                onClick = {},
            ),
        contentAlignment = Alignment.Center,
    ) {
        Column(
            modifier = Modifier.padding(horizontal = 36.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center,
        ) {
            BrandMark(size = 58.dp)
            Spacer(Modifier.height(20.dp))
            Icon(
                imageVector = Icons.Outlined.Lock,
                contentDescription = null,
                tint = colors.accent,
                modifier = Modifier.size(30.dp),
            )
            Spacer(Modifier.height(10.dp))
            Text("应用已锁定", style = MaterialTheme.typography.headlineSmall, color = colors.textPrimary)
            Spacer(Modifier.height(6.dp))
            Text(
                "验证指纹、面容、设备锁屏凭据或管理员密码后继续查看保险箱。已显示的密码与验证码缓存已清空。",
                style = MaterialTheme.typography.bodySmall,
                color = colors.textSecondary,
                textAlign = TextAlign.Center,
            )
            Spacer(Modifier.height(20.dp))
            Button(
                onClick = onRequestUnlock,
                shape = RoundedCornerShape(13.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = colors.accent,
                    contentColor = colors.onAccent,
                ),
            ) {
                Text("验证身份")
            }
        }
    }
}
