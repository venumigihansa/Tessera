// Tessera CI pipeline for Jenkins. Same checks as .github/workflows/ci.yml:
// format, vet, Rego policy tests, the full Go test suite with the race
// detector against a real Postgres, and the four service images.
//
// Needs a Jenkins node with Docker and the Docker Pipeline plugin. Run the
// local one with `make jenkins-up` (see deploy/jenkins/).

pipeline {
    agent any

    options {
        timestamps()
        timeout(time: 30, unit: 'MINUTES')
        disableConcurrentBuilds()
        buildDiscarder(logRotator(numToKeepStr: '20'))
    }

    environment {
        GO_IMAGE = 'golang:1.26'
        PG_IMAGE = 'postgres:17-alpine'
        // One named volume keeps Go's module and build caches between builds.
        GO_CACHE = '-v tessera-go-cache:/go-cache -e GOMODCACHE=/go-cache/mod -e GOCACHE=/go-cache/build -e GOFLAGS=-buildvcs=false'
    }

    stages {
        stage('Lint') {
            agent {
                docker { image env.GO_IMAGE; args env.GO_CACHE; reuseNode true }
            }
            steps {
                sh 'test -z "$(gofmt -l .)" || (echo "gofmt needed:"; gofmt -l .; exit 1)'
                sh '''
                    go vet ./...
                    go vet -tags attacks ./...
                    go vet -tags demo ./tests/demo/
                '''
            }
        }

        stage('Policy tests') {
            agent {
                docker { image env.GO_IMAGE; args env.GO_CACHE; reuseNode true }
            }
            steps {
                sh 'go tool opa test -v policies/'
                sh 'go tool opa fmt --fail --list policies/'
            }
        }

        stage('Test') {
            steps {
                script {
                    // A throwaway Postgres for this build only, removed afterwards.
                    docker.image(env.PG_IMAGE).withRun('-e POSTGRES_USER=tessera -e POSTGRES_PASSWORD=tessera -e POSTGRES_DB=tessera') { pg ->
                        docker.image(env.PG_IMAGE).inside("--link ${pg.id}:db") {
                            sh 'for i in $(seq 1 60); do pg_isready -h db -U tessera -d tessera && exit 0; sleep 1; done; exit 1'
                        }
                        docker.image(env.GO_IMAGE).inside("--link ${pg.id}:db ${env.GO_CACHE}") {
                            withEnv(['TEST_DATABASE_URL=postgres://tessera:tessera@db:5432/tessera?sslmode=disable']) {
                                sh '''
                                    mkdir -p reports
                                    go run gotest.tools/gotestsum@v1.12.0 \
                                        --junitfile reports/junit.xml --format testname \
                                        -- -race -count=1 ./...
                                '''
                            }
                        }
                    }
                }
            }
            post {
                always {
                    junit testResults: 'reports/junit.xml', allowEmptyResults: true
                }
            }
        }

        stage('Images') {
            parallel {
                stage('tessera')   { steps { sh "docker build -q -f deploy/tessera.Dockerfile -t tessera-ci/tessera:${env.BUILD_NUMBER} ." } }
                stage('mail')      { steps { sh "docker build -q -f deploy/mail.Dockerfile -t tessera-ci/mail:${env.BUILD_NUMBER} ." } }
                stage('agent')     { steps { sh "docker build -q -f deploy/agent.Dockerfile -t tessera-ci/agent:${env.BUILD_NUMBER} ." } }
                stage('dashboard') { steps { sh "docker build -q -f deploy/dashboard.Dockerfile -t tessera-ci/dashboard:${env.BUILD_NUMBER} ." } }
            }
        }
    }

    post {
        success { echo 'All checks passed.' }
        failure { echo 'Build failed: see the failed stage above.' }
    }
}
