# Kotlinx Serialization: the Retrofit converter resolves DTO serializers at runtime.
# Generated serializers and the serializer() accessor on @Serializable classes stay intact;
# the companion field is kept only on classes annotated with @Serializable.
-keepattributes *Annotation*, InnerClasses, Signature, Exceptions
-keepclassmembers class kotlinx.serialization.json.** {
    *** Companion;
}
-keepclasseswithmembers class kotlinx.serialization.json.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keep,includedescriptorclasses class com.muse.vault.**$$serializer { *; }
-if @kotlinx.serialization.Serializable class com.muse.vault.**
-keepclassmembers class <1> {
    static <1>$* Companion;
}
-keepclasseswithmembers class com.muse.vault.** {
    kotlinx.serialization.KSerializer serializer(...);
}

# Retrofit / OkHttp
-dontwarn retrofit2.**
-dontwarn okhttp3.**
-dontwarn okio.**
-dontwarn javax.annotation.**
-keepattributes RuntimeVisibleAnnotations, RuntimeVisibleParameterAnnotations
-keepclassmembers,allowshrinking,allowobfuscation interface * {
    @retrofit2.http.* <methods>;
}
-if interface * { @retrofit2.http.* <methods>; }
-keep,allowobfuscation,allowshrinking class kotlin.coroutines.Continuation

# Tink (via security-crypto) references compile-time-only errorprone annotations
-dontwarn com.google.errorprone.annotations.**
