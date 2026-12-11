// SECURITY-REVIEW: only two repositories; the Google repository is limited to Android groups.
// Project-level repositories are forbidden (FAIL_ON_PROJECT_REPOS). Rule 17.
pluginManagement {
    repositories {
        google {
            content {
                includeGroupByRegex("com\\.android.*")
                includeGroupByRegex("com\\.google.*")
                includeGroupByRegex("androidx.*")
            }
        }
        mavenCentral()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google {
            content {
                includeGroupByRegex("com\\.android.*")
                includeGroupByRegex("com\\.google.*")
                includeGroupByRegex("androidx.*")
            }
        }
        mavenCentral()
    }
}

rootProject.name = "Ashleaf"

include(
    ":app",
    ":core-storage",
    ":core-crypto",
    ":core-identity",
    ":core-parser",
    ":transport-tor",
)
