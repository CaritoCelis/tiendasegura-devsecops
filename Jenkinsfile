pipeline {
    agent any

    environment {
        IMAGE_NAME = "tiendasegura"
        CONTAINER_NAME = "tiendasegura-app"
    }

    stages {
        stage('1. Build (Construcción)') {
            steps {
                sh 'docker build -t ${IMAGE_NAME}:latest .'
            }
        }

        stage('2. Test (Pruebas de Salud)') {
            steps {
                sh '''
                    docker rm -f ${CONTAINER_NAME} || true
                    docker run -d --name ${CONTAINER_NAME} -p 5000:5000 -e DEBUG_METRICS=1 ${IMAGE_NAME}:latest
                    sleep 5
                    curl -f http://host.docker.internal:5000/health
                '''
            }
        }

        stage('3. Security Scan (OWASP ZAP)') {
            steps {
                sh '''
                    docker rm -f zap-scanner || true
                    docker run --name zap-scanner ghcr.io/zaproxy/zaproxy:stable \
                    zap-baseline.py -t http://host.docker.internal:5000 -r reporte_zap.html || true
                    docker cp zap-scanner:/zap/wrk/reporte_zap.html ./reporte_zap.html
                    docker rm -f zap-scanner || true
                '''
                archiveArtifacts artifacts: 'reporte_zap.html', allowEmptyArchive: true
            }
        }

        stage('4. Deploy (Despliegue)') {
            steps {
                sh 'echo "Aplicación desplegada en http://localhost:5000"'
            }
        }
    }
}