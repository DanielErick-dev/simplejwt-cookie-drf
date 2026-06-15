import axios, { AxiosError, AxiosResponse } from 'axios'

const api = axios.create({
    baseURL: process.env.NEXT_PUBLIC_API_URL,
    withCredentials: true,
})

api.interceptors.response.use(
    (response: AxiosResponse) => response,
    async (error: AxiosError) => {
        const original = error.config

        const isAuthRoute =
            original?.url?.includes('/token/refresh/') ||
            original?.url?.includes('/login/')

        if (error.response?.status === 401 && !original?._retry && !isAuthRoute) {
            original._retry = true
            try {
                await api.post('/token/refresh/')
                return api(original)
            } catch (refreshError) {
                if (typeof window !== 'undefined') {
                    window.location.href = '/login'
                }
                return Promise.reject(refreshError)
            }
        }

        return Promise.reject(error)
    },
)

export default api
