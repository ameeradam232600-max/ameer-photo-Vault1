name: Build APK
on: [push, workflow_dispatch]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-java@v4
        with: {distribution: temurin, java-version: 17}
      - uses: gradle/actions/setup-gradle@v4
        with: {gradle-version: '8.9'}
      - name: Write project
        run: |
          mkdir -p PhotoVault/app
          cat > PhotoVault/app/build.gradle.kts <<'ENDFILE'
          plugins { id("com.android.application"); id("org.jetbrains.kotlin.android") }
          android {
              namespace = "app.photovault"
              compileSdk = 35
              defaultConfig { applicationId = "app.photovault"; minSdk = 28; targetSdk = 35; versionCode = 1; versionName = "1.0" }
              compileOptions { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
              kotlinOptions { jvmTarget = "17" }
          }
          dependencies {
              implementation("androidx.activity:activity-ktx:1.9.3")
              implementation("androidx.fragment:fragment-ktx:1.8.5")
              implementation("androidx.biometric:biometric:1.1.0")
          }
          ENDFILE
          mkdir -p PhotoVault/app/src/main
          cat > PhotoVault/app/src/main/AndroidManifest.xml <<'ENDFILE'
          <manifest xmlns:android="http://schemas.android.com/apk/res/android">
            <application android:label="Photo Vault" android:allowBackup="false"
                android:theme="@android:style/Theme.DeviceDefault.Light.NoActionBar">
              <activity android:name=".MainActivity" android:exported="true"
                  android:configChanges="orientation|screenSize|screenLayout|keyboardHidden|uiMode">
                <intent-filter>
                  <action android:name="android.intent.action.MAIN"/>
                  <category android:name="android.intent.category.LAUNCHER"/>
                </intent-filter>
              </activity>
            </application>
          </manifest>
          ENDFILE
          mkdir -p PhotoVault/app/src/main/java/app/photovault
          cat > PhotoVault/app/src/main/java/app/photovault/MainActivity.kt <<'ENDFILE'
          package app.photovault

          import android.app.AlertDialog
          import android.graphics.Bitmap
          import android.graphics.ImageDecoder
          import android.net.Uri
          import android.os.Bundle
          import android.security.keystore.KeyGenParameterSpec
          import android.security.keystore.KeyProperties
          import android.text.InputType
          import android.view.View
          import android.view.ViewGroup
          import android.view.WindowManager
          import android.widget.*
          import androidx.activity.result.PickVisualMediaRequest
          import androidx.activity.result.contract.ActivityResultContracts.*
          import androidx.biometric.BiometricManager
          import androidx.biometric.BiometricPrompt
          import androidx.core.content.ContextCompat
          import androidx.fragment.app.FragmentActivity
          import java.io.File
          import java.nio.ByteBuffer
          import java.security.KeyStore
          import java.util.UUID
          import java.util.concurrent.Executors
          import java.util.zip.ZipEntry
          import java.util.zip.ZipInputStream
          import java.util.zip.ZipOutputStream
          import javax.crypto.Cipher
          import javax.crypto.KeyGenerator
          import javax.crypto.SecretKey
          import javax.crypto.spec.GCMParameterSpec
          import javax.crypto.spec.SecretKeySpec

          class MainActivity : FragmentActivity() {
              private lateinit var vault: Vault
              private var master: ByteArray? = null
              private var picking = false
              private val io = Executors.newSingleThreadExecutor()
              private val bio by lazy { File(filesDir, "bio") }
              private fun key(m: ByteArray) = SecretKeySpec(m, "AES")

              private val add = registerForActivityResult(PickMultipleVisualMedia()) { uris -> picked {
                  val m = master ?: return@picked toast("Unlock and try again")
                  work({
                      for (u in uris) {
                          val data = contentResolver.openInputStream(u)!!.use { it.readBytes() }
                          File(vault.photos, UUID.randomUUID().toString()).writeBytes(vault.seal(key(m), data))
                      }
                  }) { main() }
              } }

              private val backup = registerForActivityResult(CreateDocument("application/zip")) { uri -> picked {
                  if (uri != null) work({
                      ZipOutputStream(contentResolver.openOutputStream(uri)!!).use { z ->
                          for (f in listOf(vault.keyFile) + vault.photos.listFiles()!!) {
                              z.putNextEntry(ZipEntry(f.name))
                              f.inputStream().use { it.copyTo(z) }
                          }
                      }
                  }) { toast("Backup saved") }
              } }

              private val restore = registerForActivityResult(OpenDocument()) { uri -> picked {
                  if (uri != null) {
                      val input = passField("Passcode of this backup")
                      AlertDialog.Builder(this).setTitle("Restore backup").setView(input)
                          .setPositiveButton("Restore") { _, _ -> restoreFrom(uri, input.text.toString()) }
                          .setNegativeButton("Cancel", null).show()
                  }
              } }

              private fun restoreFrom(uri: Uri, pass: String) {
                  val current = master
                  var result: ByteArray? = null
                  work({
                      ZipInputStream(contentResolver.openInputStream(uri)!!).use { z ->
                          require(z.nextEntry?.name == "key")
                          val wrapped = z.readBytes()
                          val old = vault.unwrap(wrapped, pass)
                          val target = current ?: old
                          while (true) {
                              val e = z.nextEntry ?: break
                              val id = UUID.fromString(e.name).toString() // rejects unsafe file names
                              val plain = vault.open(key(old), z.readBytes())
                              File(vault.photos, id).writeBytes(vault.seal(key(target), plain))
                          }
                          if (current == null) vault.keyFile.writeBytes(wrapped)
                          result = target
                      }
                  }) { master = result; main() }
              }

              override fun onCreate(state: Bundle?) {
                  super.onCreate(state)
                  window.addFlags(WindowManager.LayoutParams.FLAG_SECURE) // no screenshots or recents preview
                  vault = Vault(filesDir)
                  lockScreen()
              }

              override fun onStop() {
                  super.onStop()
                  if (!picking && master != null) lockScreen()
              }

              private fun picked(block: () -> Unit) { picking = false; block() }

              private fun work(job: () -> Unit, done: () -> Unit) {
                  io.execute {
                      val ok = runCatching(job).isSuccess
                      runOnUiThread { if (ok) done() else toast("Failed. Check your passcode or file.") }
                  }
              }

              private fun toast(s: String) = Toast.makeText(this, s, Toast.LENGTH_LONG).show()
              private fun column() = LinearLayout(this).apply {
                  orientation = LinearLayout.VERTICAL; fitsSystemWindows = true; setPadding(32, 32, 32, 32)
              }
              private fun LinearLayout.button(t: String, onClick: () -> Unit) =
                  addView(Button(context).apply { text = t; setOnClickListener { onClick() } })
              private fun passField(h: String) = EditText(this).apply {
                  hint = h; inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
              }

              private fun lockScreen() {
                  master = null
                  val root = column()
                  val fresh = !vault.keyFile.exists()
                  val pass = passField(if (fresh) "New passcode (8+ characters)" else "Passcode")
                  val again = passField("Repeat passcode")
                  root.addView(pass)
                  if (fresh) root.addView(again)
                  root.button(if (fresh) "Create vault" else "Unlock") {
                      val p = pass.text.toString()
                      if (fresh && (p.length < 8 || p != again.text.toString())) return@button toast("Use 8+ matching characters")
                      var m: ByteArray? = null
                      work({
                          m = if (fresh) vault.random(32).also { vault.keyFile.writeBytes(vault.wrap(it, p)) }
                          else vault.unwrap(vault.keyFile.readBytes(), p)
                      }) { master = m; main() }
                  }
                  if (fresh) root.button("Restore a backup") { picking = true; restore.launch(arrayOf("application/zip")) }
                  else if (bio.exists()) root.button("Use fingerprint") { fingerprint(false) }
                  setContentView(root)
              }

              /** The master key is also stored encrypted by a hardware key that needs your fingerprint or face. */
              private fun fingerprint(enable: Boolean) {
                  val strong = BiometricManager.Authenticators.BIOMETRIC_STRONG
                  if (BiometricManager.from(this).canAuthenticate(strong) != BiometricManager.BIOMETRIC_SUCCESS)
                      return toast("Set up a fingerprint or secure face unlock in phone settings")
                  val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                  val saved = if (enable) null else bio.readBytes()
                  try {
                      if (enable) {
                          val g = KeyGenerator.getInstance("AES", "AndroidKeyStore")
                          g.init(KeyGenParameterSpec.Builder("vault", KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                              .setBlockModes("GCM").setEncryptionPaddings("NoPadding")
                              .setUserAuthenticationRequired(true).build())
                          cipher.init(Cipher.ENCRYPT_MODE, g.generateKey())
                      } else {
                          val k = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.getKey("vault", null) as SecretKey
                          cipher.init(Cipher.DECRYPT_MODE, k, GCMParameterSpec(128, saved!!, 0, 12))
                      }
                  } catch (e: Exception) {
                      bio.delete(); return toast("Fingerprint unlock was reset. Use your passcode.")
                  }
                  val callback = object : BiometricPrompt.AuthenticationCallback() {
                      override fun onAuthenticationSucceeded(r: BiometricPrompt.AuthenticationResult) {
                          val c = r.cryptoObject!!.cipher!!
                          if (enable) {
                              val m = master ?: return
                              val body = c.doFinal(m)
                              bio.writeBytes(c.iv + body); toast("Fingerprint unlock is on")
                          } else { master = c.doFinal(saved!!, 12, saved.size - 12); main() }
                      }
                  }
                  val info = BiometricPrompt.PromptInfo.Builder().setTitle("Photo Vault")
                      .setNegativeButtonText("Cancel").setAllowedAuthenticators(strong).build()
                  BiometricPrompt(this, ContextCompat.getMainExecutor(this), callback)
                      .authenticate(info, BiometricPrompt.CryptoObject(cipher))
              }

              private fun decode(m: ByteArray, f: File, max: Int): Bitmap {
                  val src = ImageDecoder.createSource(ByteBuffer.wrap(vault.open(key(m), f.readBytes())))
                  return ImageDecoder.decodeBitmap(src) { d, info, _ ->
                      val big = maxOf(info.size.width, info.size.height)
                      d.setTargetSampleSize(maxOf(1, big / max))
                  }
              }

              private fun main() {
                  val m = master ?: return
                  val root = column()
                  val top = column().apply { fitsSystemWindows = false; setPadding(0, 0, 0, 0) }
                  top.button("Add photos") { picking = true; add.launch(PickVisualMediaRequest(PickVisualMedia.ImageOnly)) }
                  top.button("Back up") { picking = true; backup.launch("photo-vault-backup.zip") }
                  top.button("Restore") { picking = true; restore.launch(arrayOf("application/zip")) }
                  top.button("Turn on fingerprint") { fingerprint(true) }
                  top.button("Lock") { lockScreen() }
                  root.addView(top)
                  val thumbs = mutableListOf<Pair<File, Bitmap>>()
                  val adapter = object : BaseAdapter() {
                      override fun getCount() = thumbs.size
                      override fun getItem(i: Int) = thumbs[i]
                      override fun getItemId(i: Int) = i.toLong()
                      override fun getView(i: Int, old: View?, parent: ViewGroup) =
                          (old as? ImageView ?: ImageView(this@MainActivity).apply {
                              layoutParams = AbsListView.LayoutParams(-1, 320); scaleType = ImageView.ScaleType.CENTER_CROP
                          }).apply { setImageBitmap(thumbs[i].second) }
                  }
                  root.addView(GridView(this).apply {
                      numColumns = 3; horizontalSpacing = 8; verticalSpacing = 8; this.adapter = adapter
                      setOnItemClickListener { _, _, i, _ -> viewer(thumbs[i].first) }
                  }, LinearLayout.LayoutParams(-1, 0, 1f))
                  setContentView(root)
                  io.execute {
                      for (f in vault.photos.listFiles()!!.sortedByDescending { it.lastModified() }) {
                          val b = runCatching { decode(m, f, 320) }.getOrNull() ?: continue
                          runOnUiThread { thumbs.add(f to b); adapter.notifyDataSetChanged() }
                      }
                  }
              }

              private fun viewer(f: File) {
                  val m = master ?: return
                  var bitmap: Bitmap? = null
                  work({ bitmap = decode(m, f, 2048) }) {
                      if (master == null) return@work
                      val root = column()
                      root.button("Close") { main() }
                      root.button("Delete") {
                          AlertDialog.Builder(this).setMessage("Delete this photo from the vault?")
                              .setPositiveButton("Delete") { _, _ -> f.delete(); main() }
                              .setNegativeButton("Cancel", null).show()
                      }
                      root.addView(ImageView(this).apply { setImageBitmap(bitmap) }, LinearLayout.LayoutParams(-1, 0, 1f))
                      setContentView(root)
                  }
              }
          }
          ENDFILE
          mkdir -p PhotoVault/app/src/main/java/app/photovault
          cat > PhotoVault/app/src/main/java/app/photovault/Vault.kt <<'ENDFILE'
          package app.photovault

          import java.io.File
          import java.security.SecureRandom
          import javax.crypto.Cipher
          import javax.crypto.SecretKey
          import javax.crypto.SecretKeyFactory
          import javax.crypto.spec.GCMParameterSpec
          import javax.crypto.spec.PBEKeySpec
          import javax.crypto.spec.SecretKeySpec

          /** A random master key encrypts photos. The passcode only encrypts the master key. */
          class Vault(dir: File) {
              val keyFile = File(dir, "key")
              val photos = File(dir, "photos").apply { mkdirs() }

              fun seal(key: SecretKey, data: ByteArray): ByteArray {
                  val c = Cipher.getInstance("AES/GCM/NoPadding")
                  c.init(Cipher.ENCRYPT_MODE, key)
                  val body = c.doFinal(data)
                  return c.iv + body
              }

              fun open(key: SecretKey, blob: ByteArray): ByteArray {
                  val c = Cipher.getInstance("AES/GCM/NoPadding")
                  c.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, blob, 0, 12))
                  return c.doFinal(blob, 12, blob.size - 12)
              }

              private fun derive(pass: String, salt: ByteArray): SecretKey {
                  val spec = PBEKeySpec(pass.toCharArray(), salt, 600_000, 256)
                  val bytes = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
                  return SecretKeySpec(bytes, "AES")
              }

              fun random(n: Int) = ByteArray(n).also { SecureRandom().nextBytes(it) }

              fun wrap(master: ByteArray, pass: String): ByteArray {
                  val salt = random(16)
                  return salt + seal(derive(pass, salt), master)
              }

              /** Throws if the passcode is wrong. */
              fun unwrap(blob: ByteArray, pass: String): ByteArray =
                  open(derive(pass, blob.copyOfRange(0, 16)), blob.copyOfRange(16, blob.size))
          }
          ENDFILE
          mkdir -p PhotoVault/.
          cat > PhotoVault/build.gradle.kts <<'ENDFILE'
          plugins {
              id("com.android.application") version "8.7.3" apply false
              id("org.jetbrains.kotlin.android") version "2.0.21" apply false
          }
          ENDFILE
          mkdir -p PhotoVault/.
          cat > PhotoVault/gradle.properties <<'ENDFILE'
          android.useAndroidX=true
          ENDFILE
          mkdir -p PhotoVault/gradle/wrapper
          cat > PhotoVault/gradle/wrapper/gradle-wrapper.properties <<'ENDFILE'
          distributionUrl=https\://services.gradle.org/distributions/gradle-8.9-bin.zip
          ENDFILE
          mkdir -p PhotoVault/.
          cat > PhotoVault/settings.gradle.kts <<'ENDFILE'
          pluginManagement { repositories { google(); mavenCentral(); gradlePluginPortal() } }
          dependencyResolutionManagement { repositories { google(); mavenCentral() } }
          rootProject.name = "PhotoVault"
          include(":app")
          ENDFILE
      - run: gradle -p PhotoVault assembleDebug
      - uses: actions/upload-artifact@v4
        with:
          name: PhotoVault-apk
          path: PhotoVault/app/build/outputs/apk/debug/app-debug.apk
